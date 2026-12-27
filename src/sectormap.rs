//! Classic Norton Disk Doctor (NDD)-style 2D visual sector map and read-only Hex+ASCII
//! sector inspector.
//!
//! Strictly read-only (`O_RDONLY` via [`BlockReader::read_shared`]): never modifies source
//! evidence, never mounts volumes, and is permitted in `--agent` mode.
//!
//! When multiple structures or states fall inside a single downsampled grid cell, the
//! highest-priority classification wins:
//! `Bad` > `Metadata` > `Journal` > `Deleted` > `Used` > `Free`.

use crate::{
    clone,
    disk::{self, FsKind, Origin, ReadAt, TableKind},
    error::{Error, Result},
    fs_btrfs,
    fs_ext::{
        layout::{self as ext_l, field, le16, le32},
        superblock::{BACKUP_PROBE_GROUPS, Superblock as ExtSuperblock},
    },
    fs_f2fs, fs_fat,
    fs_mac::{self, hfs, layout::hfs as hfs_l},
    fs_ntfs::{self, layout as ntfs_l},
    fs_xfs, fs_zfs,
    progress::Progress,
    rescue::{
        mapfile::{BlockStatus, RescueMap},
        priority::{PriorityMode, PriorityTier, plan_with_reader},
    },
    safety::reader::BlockReader,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::PathBuf};

/// Minimum and maximum grid dimensions accepted for downsampled maps.
const MIN_GRID: usize = 1;
const MAX_COLS: usize = 256;
const MAX_ROWS: usize = 128;
/// Maximum byte length dumped by [`read_sector_hex`] (64 KiB).
const MAX_HEX_DUMP_BYTES: usize = 64 * 1024;
/// Upper bound on Ext inodes inspected when `include_deleted` is requested.
const MAX_DELETED_EXT_INODES: u64 = 65_536;
/// Upper bound on F2FS Main-area segments scanned via SIT for `Used` block ranges.
const MAX_F2FS_SIT_SEGMENTS: u32 = 16_384;
/// Upper bound on Ext backup superblocks checked.
const MAX_EXT_BACKUP_GROUPS: usize = 64;

/// Classification of a cell in the 2D sector map, ordered strictly by visual priority.
///
/// Higher variants override lower variants when multiple ranges share a single cell:
/// `Bad` > `Metadata` > `Journal` > `Deleted` > `Used` > `Free`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CellKind {
    /// Unallocated free space.
    #[default]
    Free = 0,
    /// Live allocated data blocks or clusters.
    Used = 1,
    /// Byte ranges belonging to recoverable deleted or orphan file candidates.
    Deleted = 2,
    /// Filesystem journal or change-log region (Ext JBD2, NTFS `$LogFile`/`$UsnJrnl`, HFS+ journal, XFS log).
    Journal = 3,
    /// Partition tables, superblocks/VBRs, allocation tables, inode tables, `$MFT`, catalogs, vdev labels.
    Metadata = 4,
    /// Unreadable sectors reported by `BlockReader::bad_ranges` or a rescue mapfile.
    Bad = 5,
}

impl CellKind {
    /// All six classifications in descending visual-priority (legend) order.
    pub const LEGEND_ORDER: [Self; 6] = [
        Self::Bad,
        Self::Metadata,
        Self::Journal,
        Self::Deleted,
        Self::Used,
        Self::Free,
    ];

    /// Plain ASCII single-character glyph suitable for piped output and non-Unicode terminals.
    pub fn ascii_glyph(self) -> char {
        match self {
            Self::Bad => 'B',
            Self::Metadata => 'M',
            Self::Journal => 'J',
            Self::Deleted => 'D',
            Self::Used => 'U',
            Self::Free => '.',
        }
    }

    /// Single-column Unicode glyph suitable for UTF-8 terminal screens.
    pub fn unicode_glyph(self) -> char {
        match self {
            Self::Bad => '✗',
            Self::Metadata => 'M',
            Self::Journal => 'J',
            Self::Deleted => 'D',
            Self::Used => 'U',
            Self::Free => '·',
        }
    }

    /// Short human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Bad => "Bad",
            Self::Metadata => "Metadata",
            Self::Journal => "Journal",
            Self::Deleted => "Deleted",
            Self::Used => "Used",
            Self::Free => "Free",
        }
    }
}

/// One cell in the rendered 2D sector map covering `[start_byte, end_byte)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectorCell {
    pub kind: CellKind,
    pub start_byte: u64,
    pub end_byte: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Cell count and percentage share for one [`CellKind`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct KindSummary {
    pub cells: usize,
    pub percent: f64,
}

/// Aggregate cell counts and percentages across all six [`CellKind`] categories.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SectorMapSummary {
    pub total_cells: usize,
    pub bad: KindSummary,
    pub metadata: KindSummary,
    pub journal: KindSummary,
    pub deleted: KindSummary,
    pub used: KindSummary,
    pub free: KindSummary,
}

/// Configuration for [`build_sector_map`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SectorMapOptions {
    /// Grid width in columns (clamped to `1..=256`).
    pub cols: usize,
    /// Grid height in rows (clamped to `1..=128`).
    pub rows: usize,
    /// Optional start byte offset of the zoom window (relative to `reader` start).
    pub view_start: Option<u64>,
    /// Optional byte length of the zoom window (defaults to remainder of `reader`).
    pub view_len: Option<u64>,
    /// Optional GNU-ddrescue-compatible mapfile flagging bad/untrimmed/unscraped sectors.
    pub mapfile: Option<PathBuf>,
    /// When true, perform a fast read-only pass to mark recoverable deleted candidates as `Deleted`.
    pub include_deleted: bool,
    /// Optional sector-size override (defaults to `reader.sector_size()`, minimum 512).
    pub sector_size: Option<u32>,
}

impl Default for SectorMapOptions {
    fn default() -> Self {
        Self {
            cols: 64,
            rows: 16,
            view_start: None,
            view_len: None,
            mapfile: None,
            include_deleted: false,
            sector_size: None,
        }
    }
}

/// Complete downsampled 2D sector map report returned by [`build_sector_map`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SectorMapReport {
    pub source: String,
    pub total_bytes: u64,
    pub sector_size: u32,
    pub block_size: u32,
    pub cols: usize,
    pub rows: usize,
    pub bytes_per_cell: u64,
    pub view_start: u64,
    pub view_len: u64,
    pub table_kind: String,
    pub filesystems: Vec<String>,
    pub cells: Vec<SectorCell>,
    pub summary: SectorMapSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// One 16-byte-per-row line in a classic Hex + ASCII dump.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexRow {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub hex: String,
    pub ascii: String,
}

/// Result of [`read_sector_hex`], including smart structural header annotations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexDump {
    pub offset: u64,
    pub length: usize,
    pub total_bytes: u64,
    pub sector_size: u32,
    pub lba: u64,
    pub annotations: Vec<String>,
    pub rows: Vec<HexRow>,
    pub unreadable: bool,
}

/// Shared read-only slice adapter backed solely by `BlockReader::read_shared`.
struct SliceReader<'a> {
    reader: &'a BlockReader,
    base: u64,
    len: u64,
    impaired: bool,
}

impl<'a> SliceReader<'a> {
    fn new(reader: &'a BlockReader, base: u64, len: u64) -> Self {
        let clamped_len = len.min(reader.length.saturating_sub(base));
        Self {
            reader,
            base,
            len: clamped_len,
            impaired: false,
        }
    }

    fn read_exact(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::Invalid("sectormap read offset overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("sectormap read past region end".into()));
        }
        let abs = self
            .base
            .checked_add(offset)
            .ok_or_else(|| Error::Invalid("sectormap read base overflow".into()))?;
        match self.reader.read_shared(abs, buf) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.impaired = true;
                Err(e)
            }
        }
    }

    fn read_vec(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.read_exact(offset, &mut buf)?;
        Ok(buf)
    }
}

impl ReadAt for SliceReader<'_> {
    fn size(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("sectormap read offset overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("sectormap read past region end".into()));
        }
        self.reader.read_shared(self.base + offset, out)
    }
}

impl fs_fat::Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.impaired
    }
}

impl fs_ntfs::Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.impaired
    }
}

impl fs_mac::Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.impaired
    }
}

impl fs_xfs::Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.impaired
    }
}

impl fs_f2fs::layout::Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.impaired
    }
}

impl fs_btrfs::Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.impaired
    }
}

impl fs_zfs::Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.impaired
    }
}

struct Interval {
    start: u64,
    end: u64,
    kind: CellKind,
    label: Option<String>,
    /// True for generic fallback labels (e.g. `region_head`, `ext_header`) that more specific
    /// labels of the same `CellKind` should replace.
    generic: bool,
}

/// Build a downsampled 2D sector map over `reader` strictly read-only.
///
/// Errors only if `opts.mapfile` is supplied and cannot be read or fails validation against
/// `reader.length`. Unreadable disk headers degrade gracefully into warnings.
pub fn build_sector_map(
    reader: &BlockReader,
    source: &str,
    opts: &SectorMapOptions,
) -> Result<SectorMapReport> {
    let mut extra_bad = Vec::new();
    if let Some(map_path) = opts.mapfile.as_deref() {
        let rescue_map = RescueMap::load(map_path, reader.length)?;
        for r in &rescue_map.ranges {
            let label = match r.status {
                BlockStatus::BadSector => Some("Bad sector (mapfile)".to_owned()),
                BlockStatus::NonTrimmed => Some("Non-trimmed (mapfile)".to_owned()),
                BlockStatus::NonScraped => Some("Non-scraped (mapfile)".to_owned()),
                BlockStatus::NonTried | BlockStatus::Finished => continue,
            };
            extra_bad.push((r.offset, r.end(), label));
        }
    }
    build_sector_map_with_extra_bad(reader, source, opts, &extra_bad)
}

/// Internal builder accepting pre-resolved bad ranges (used when CLI narrows to a partition
/// after validating a whole-disk rescue mapfile).
pub(crate) fn build_sector_map_with_extra_bad(
    reader: &BlockReader,
    source: &str,
    opts: &SectorMapOptions,
    extra_bad: &[(u64, u64, Option<String>)],
) -> Result<SectorMapReport> {
    let total_bytes = reader.length;
    let sector_size = opts
        .sector_size
        .unwrap_or_else(|| reader.sector_size())
        .max(512);
    let cols = opts.cols.clamp(MIN_GRID, MAX_COLS);
    let rows = opts.rows.clamp(MIN_GRID, MAX_ROWS);
    let grid_cells = cols.saturating_mul(rows);

    let view_start = opts.view_start.unwrap_or(0).min(total_bytes);
    let max_view = total_bytes.saturating_sub(view_start);
    let view_len = opts.view_len.unwrap_or(max_view).min(max_view);
    let view_end = view_start.saturating_add(view_len);

    let bytes_per_cell = if view_len == 0 || grid_cells == 0 {
        0
    } else {
        view_len.div_ceil(grid_cells as u64).max(1)
    };

    let mut cells = Vec::new();
    let mut cell_generic = Vec::new();
    if bytes_per_cell > 0 {
        for idx in 0..grid_cells {
            let start = view_start.saturating_add((idx as u64).saturating_mul(bytes_per_cell));
            if start >= view_end {
                break;
            }
            let end = start.saturating_add(bytes_per_cell).min(view_end);
            cells.push(SectorCell {
                kind: CellKind::Free,
                start_byte: start,
                end_byte: end,
                label: None,
            });
            cell_generic.push(true);
        }
    }

    let mut warnings = Vec::new();
    let mut intervals: Vec<Interval> = Vec::new();
    let mut part_labels: Vec<(u64, u64, String)> = Vec::new();

    // 1. Bad ranges from BlockReader + optional rescue mapfile.
    for br in reader.bad_ranges() {
        let end = br.offset.saturating_add(br.length);
        if end > br.offset {
            intervals.push(Interval {
                start: br.offset,
                end,
                kind: CellKind::Bad,
                label: Some("Bad sector (I/O error)".to_owned()),
                generic: false,
            });
        }
    }
    for (start, end, label) in extra_bad {
        if *end > *start {
            intervals.push(Interval {
                start: *start,
                end: *end,
                kind: CellKind::Bad,
                label: label.clone(),
                generic: false,
            });
        }
    }

    // 2. Reuse rescue::priority for partition tables, core metadata, and journals.
    let plan = plan_with_reader(reader, PriorityMode::Metadata, &[], false, sector_size);
    warnings.extend(plan.warnings);
    let mut filesystems = plan.filesystems;
    let table_kind = plan.table_kind;

    for pr in plan.ranges {
        let end = pr.offset.saturating_add(pr.length);
        if end <= pr.offset || pr.tier != PriorityTier::Metadata {
            continue;
        }
        let (kind, pretty, generic) = classify_priority_label(&pr.label);
        intervals.push(Interval {
            start: pr.offset,
            end,
            kind,
            label: Some(pretty.to_owned()),
            generic,
        });
    }

    // 3. Probe partitions / whole volume for additional metadata labels, journals, used blocks,
    //    and optional deleted candidates.
    let layout_opts = disk::Options {
        sector_size: Some(sector_size),
        search_bytes: 0,
        ..disk::Options::default()
    };
    let layout = disk::layout(reader, &layout_opts, &mut |_, _| Ok(()));
    let target_regions: Vec<(u64, u64, FsKind, Option<String>)> = match layout {
        Ok(l) => {
            let has_table = l.table != TableKind::None;
            if has_table {
                l.regions
                    .into_iter()
                    .filter_map(|r| match r.origin {
                        Origin::Gpt(n) | Origin::Mbr(n) => {
                            let pname = format!("Partition {n}");
                            part_labels.push((
                                r.start,
                                r.start.saturating_add(r.len),
                                pname.clone(),
                            ));
                            Some((r.start, r.len, r.fs, Some(pname)))
                        }
                        _ => None,
                    })
                    .collect()
            } else {
                let fs_hint = l
                    .regions
                    .iter()
                    .find(|r| r.origin == Origin::Whole)
                    .map_or(FsKind::Unknown, |r| r.fs);
                vec![(0, total_bytes, fs_hint, None)]
            }
        }
        Err(_) => vec![(0, total_bytes, FsKind::Unknown, None)],
    };

    let mut block_size = sector_size;
    let mut picked_block_size = false;

    for (start, len, fs_hint, _pname) in target_regions {
        if start >= total_bytes || len == 0 {
            continue;
        }
        let clamped_len = len.min(total_bytes - start);
        let mut media = SliceReader::new(reader, start, clamped_len);
        let fs_kind = if fs_hint == FsKind::Unknown {
            detect_region_fs(&mut media)
        } else {
            fs_hint
        };
        let fs_name = fs_kind.name().to_owned();
        if fs_kind != FsKind::Unknown && !filesystems.contains(&fs_name) {
            filesystems.push(fs_name);
        }

        // 3a. Exact used-space ranges via crate::clone::allocated_ranges.
        let alloc = clone::allocated_ranges(reader, start, clamped_len);
        if alloc.exact_bitmap {
            for r in alloc.ranges {
                let end = r.offset.saturating_add(r.length);
                if end > r.offset {
                    intervals.push(Interval {
                        start: r.offset,
                        end,
                        kind: CellKind::Used,
                        label: Some("Allocated data".to_owned()),
                        generic: true,
                    });
                }
            }
        }

        // 3b. Filesystem-specific labels, journals, block_size, and extra Used/Metadata coverage.
        match fs_kind {
            FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => {
                if let Some(bs) = enrich_ext(
                    &mut media,
                    start,
                    clamped_len,
                    opts.include_deleted,
                    &mut intervals,
                    &mut warnings,
                ) && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
            }
            FsKind::Fat(_) => {
                if let Some(bs) = enrich_fat(
                    &mut media,
                    start,
                    opts.include_deleted,
                    &mut intervals,
                    &mut warnings,
                ) && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
            }
            FsKind::Ntfs => {
                if let Some(bs) = enrich_ntfs(
                    &mut media,
                    start,
                    clamped_len,
                    opts.include_deleted,
                    &mut intervals,
                    &mut warnings,
                ) && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
            }
            FsKind::Mac(fs_mac::MacKind::HfsPlus | fs_mac::MacKind::HfsX) => {
                if let Some(bs) = enrich_hfs(&mut media, start, &mut intervals, &mut warnings)
                    && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
            }
            FsKind::Xfs => {
                if let Some(bs) = enrich_xfs(&mut media, start, &mut intervals, &mut warnings)
                    && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
            }
            FsKind::Btrfs => {
                if let Some(bs) = enrich_btrfs(&mut media, start, clamped_len, &mut intervals)
                    && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
            }
            FsKind::F2fs => {
                if let Some(bs) = enrich_f2fs(&mut media, start, clamped_len, &mut intervals)
                    && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
            }
            FsKind::Zfs => {
                enrich_zfs(&mut media, start, clamped_len, &mut intervals);
            }
            _ => {
                // Still check for Btrfs/ZFS/F2FS magic if partition table had unknown hint.
                if let Some(bs) = enrich_btrfs(&mut media, start, clamped_len, &mut intervals)
                    && !picked_block_size
                {
                    block_size = bs;
                    picked_block_size = true;
                }
                enrich_zfs(&mut media, start, clamped_len, &mut intervals);
            }
        }
    }

    // 4. Paint intervals into downsampled cells in O(intervals + cells).
    if bytes_per_cell > 0 && !cells.is_empty() {
        for iv in intervals {
            if iv.end <= view_start || iv.start >= view_end {
                continue;
            }
            let lo = iv.start.max(view_start);
            let hi = iv.end.min(view_end);
            if hi <= lo {
                continue;
            }
            let first = ((lo - view_start) / bytes_per_cell) as usize;
            let last = (((hi - 1) - view_start) / bytes_per_cell) as usize;
            let end_idx = last.min(cells.len() - 1);
            for idx in first..=end_idx {
                let cell = &mut cells[idx];
                if iv.kind > cell.kind {
                    cell.kind = iv.kind;
                    cell.label = iv.label.clone();
                    cell_generic[idx] = iv.generic;
                } else if iv.kind == cell.kind
                    && let Some(lbl) = &iv.label
                    && (cell.label.is_none() || (cell_generic[idx] && !iv.generic))
                {
                    cell.label = Some(lbl.clone());
                    cell_generic[idx] = iv.generic;
                }
            }
        }

        // Fill fallback partition label on cells that don't yet have a specific structure label.
        for (p_start, p_end, p_label) in part_labels {
            if p_end <= view_start || p_start >= view_end {
                continue;
            }
            let lo = p_start.max(view_start);
            let hi = p_end.min(view_end);
            if hi <= lo {
                continue;
            }
            let first = ((lo - view_start) / bytes_per_cell) as usize;
            let last = (((hi - 1) - view_start) / bytes_per_cell) as usize;
            let end_idx = last.min(cells.len() - 1);
            for idx in first..=end_idx {
                let cell = &mut cells[idx];
                if cell.label.is_none() || (cell_generic[idx] && cell.kind == CellKind::Used) {
                    cell.label = Some(if cell.kind == CellKind::Used {
                        format!("{p_label} (used)")
                    } else {
                        p_label.clone()
                    });
                    cell_generic[idx] = true;
                }
            }
        }
    }

    let summary = compute_summary(&cells);

    Ok(SectorMapReport {
        source: source.to_owned(),
        total_bytes,
        sector_size,
        block_size,
        cols,
        rows,
        bytes_per_cell,
        view_start,
        view_len,
        table_kind,
        filesystems,
        cells,
        summary,
        warnings,
    })
}

fn compute_summary(cells: &[SectorCell]) -> SectorMapSummary {
    let mut bad = 0usize;
    let mut metadata = 0usize;
    let mut journal = 0usize;
    let mut deleted = 0usize;
    let mut used = 0usize;
    let mut free = 0usize;
    for c in cells {
        match c.kind {
            CellKind::Bad => bad += 1,
            CellKind::Metadata => metadata += 1,
            CellKind::Journal => journal += 1,
            CellKind::Deleted => deleted += 1,
            CellKind::Used => used += 1,
            CellKind::Free => free += 1,
        }
    }
    let total = cells.len();
    let ks = |count: usize| KindSummary {
        cells: count,
        percent: if total == 0 {
            0.0
        } else {
            ((count as f64) * 1000.0 / (total as f64)).round() / 10.0
        },
    };
    SectorMapSummary {
        total_cells: total,
        bad: ks(bad),
        metadata: ks(metadata),
        journal: ks(journal),
        deleted: ks(deleted),
        used: ks(used),
        free: ks(free),
    }
}

fn classify_priority_label(raw: &str) -> (CellKind, &'static str, bool) {
    match raw {
        "ext_journal" | "ext_journal_map" => (CellKind::Journal, "Ext Journal", false),
        "ntfs_logfile" => (CellKind::Journal, "$LogFile", false),
        "xfs_journal" => (CellKind::Journal, "XFS Journal", false),
        "mbr" => (CellKind::Metadata, "MBR", false),
        "protective_mbr" => (CellKind::Metadata, "Protective MBR", false),
        "gpt_primary_header" => (CellKind::Metadata, "GPT Header", false),
        "gpt_primary_entries" => (CellKind::Metadata, "GPT Entries", false),
        "gpt_backup_header" => (CellKind::Metadata, "GPT Backup Header", false),
        "gpt_backup_entries" => (CellKind::Metadata, "GPT Backup Entries", false),
        "gpt_primary_fallback" => (CellKind::Metadata, "GPT Area", true),
        "mbr_ebr" => (CellKind::Metadata, "EBR", false),
        "ext_superblock" => (CellKind::Metadata, "Ext Superblock", false),
        "ext_header" => (CellKind::Metadata, "Ext Header", true),
        "ext_bgdt" => (CellKind::Metadata, "Ext BGDT", false),
        "ext_block_bitmap" => (CellKind::Metadata, "Ext Block Bitmap", false),
        "ext_inode_bitmap" => (CellKind::Metadata, "Ext Inode Bitmap", false),
        "ext_inode_table" => (CellKind::Metadata, "Ext Inode Table", false),
        "ext_backup_super" => (CellKind::Metadata, "Ext Backup Superblock", false),
        "fat_boot" => (CellKind::Metadata, "FAT Boot", false),
        "fat_tables" => (CellKind::Metadata, "FAT Tables", true),
        "fat32_root_dir" => (CellKind::Metadata, "FAT32 Root Dir", false),
        "exfat_root_dir" => (CellKind::Metadata, "exFAT Root Dir", false),
        "exfat_system_stream" => (CellKind::Metadata, "exFAT System Stream", false),
        "ntfs_boot" => (CellKind::Metadata, "NTFS VBR", false),
        "ntfs_backup_boot" => (CellKind::Metadata, "NTFS Backup VBR", false),
        "ntfs_tail_boot" => (CellKind::Metadata, "NTFS Tail VBR", true),
        "ntfs_mft" => (CellKind::Metadata, "$MFT", false),
        "ntfs_mft_hint" => (CellKind::Metadata, "$MFT", true),
        "ntfs_mft_mirr" => (CellKind::Metadata, "$MFTMirr", false),
        "ntfs_mft_mirr_hint" => (CellKind::Metadata, "$MFTMirr", true),
        "ntfs_bitmap" => (CellKind::Metadata, "$Bitmap", false),
        "hfs_header" => (CellKind::Metadata, "HFS+ Header", true),
        "hfs_wrapper" => (CellKind::Metadata, "HFS+ Wrapper", false),
        "hfs_vh" => (CellKind::Metadata, "HFS+ Volume Header", false),
        "hfs_alt_vh" => (CellKind::Metadata, "HFS+ Alt Volume Header", false),
        "hfs_allocation_file" => (CellKind::Metadata, "HFS+ Allocation", false),
        "hfs_extents_file" => (CellKind::Metadata, "HFS+ Extents", false),
        "hfs_catalog_file" => (CellKind::Metadata, "HFS+ Catalog", false),
        "xfs_superblock" => (CellKind::Metadata, "XFS Superblock", false),
        "xfs_ag_header" => (CellKind::Metadata, "XFS AG Header", false),
        "region_head" => (CellKind::Metadata, "Partition Header", true),
        _ => (CellKind::Metadata, "Metadata", true),
    }
}

fn detect_region_fs(media: &mut SliceReader<'_>) -> FsKind {
    let head_len = media.len.min(8192) as usize;
    if let Ok(head) = media.read_vec(0, head_len) {
        if let Some((k, _)) = fs_fat::probe(&head) {
            return FsKind::Fat(k);
        }
        if fs_ntfs::probe(&head).is_some() {
            return FsKind::Ntfs;
        }
        if let Some((k, _)) = fs_mac::probe_head(&head) {
            return FsKind::Mac(k);
        }
        if fs_xfs::probe(&head).is_some() {
            return FsKind::Xfs;
        }
        if fs_f2fs::superblock::probe_head(&head).is_some() {
            return FsKind::F2fs;
        }
        if let Some(raw_sb) = head.get(1024..2048)
            && raw_sb.get(0x38..0x3a) == Some(&[0x53, 0xef])
            && let Ok(sb) = ExtSuperblock::parse(raw_sb, media.len)
        {
            return if sb.incompat & 0xc0 != 0 {
                FsKind::Ext4
            } else if sb.compat & 0x04 != 0 {
                FsKind::Ext3
            } else {
                FsKind::Ext2
            };
        }
    }
    if fs_btrfs::superblock::has_primary_magic(media) {
        return FsKind::Btrfs;
    }
    FsKind::Unknown
}

fn enrich_ext(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    include_deleted: bool,
    intervals: &mut Vec<Interval>,
    warnings: &mut Vec<String>,
) -> Option<u32> {
    let mut sb_buf = [0u8; ext_l::SUPER_SIZE];
    let parsed = if media.read_exact(ext_l::SUPER_OFFSET, &mut sb_buf).is_ok() {
        ExtSuperblock::parse(&sb_buf, region_len).ok()
    } else {
        None
    };
    let sb = match parsed {
        Some(s) => s,
        None => {
            let mut found = None;
            'probe: for log in 0..=6u32 {
                let bs = 1024u64 << log;
                let first = u64::from(log == 0);
                for group in BACKUP_PROBE_GROUPS {
                    let Some(at) = (group * 8 * bs + first).checked_mul(bs) else {
                        continue;
                    };
                    if at.saturating_add(ext_l::SUPER_SIZE as u64) > region_len {
                        continue;
                    }
                    if media.read_exact(at, &mut sb_buf).is_ok()
                        && let Ok(cand) = ExtSuperblock::parse(&sb_buf, region_len)
                        && u64::from(le16(&sb_buf, ext_l::BLOCK_GROUP_NR).unwrap_or(u16::MAX))
                            == group
                        && u64::from(cand.block_size) == bs
                    {
                        found = Some(cand);
                        break 'probe;
                    }
                }
            }
            found?
        }
    };

    let bs = u64::from(sb.block_size);
    let label = if sb.incompat & 0xc0 != 0 {
        "Ext4 Superblock"
    } else if sb.compat & 0x04 != 0 {
        "Ext3 Superblock"
    } else {
        "Ext2 Superblock"
    };
    let sb_start = base.saturating_add(ext_l::SUPER_OFFSET);
    intervals.push(Interval {
        start: sb_start,
        end: sb_start.saturating_add(ext_l::SUPER_SIZE as u64),
        kind: CellKind::Metadata,
        label: Some(label.to_owned()),
        generic: false,
    });

    if !include_deleted {
        return Some(sb.block_size);
    }

    // Fast read-only deleted-inode pass (unlinked regular files with dtime != 0 and intact runs).
    let gdt_blk = u64::from(sb.first_data_block).saturating_add(1);
    let Some(gdt_bytes) = sb.groups.checked_mul(u64::from(sb.descriptor_size)) else {
        return Some(sb.block_size);
    };
    if gdt_bytes > 64 * 1024 * 1024 {
        warnings.push("SECTORMAP_EXT_GDT_TOO_LARGE skipped deleted-inode pass".into());
        return Some(sb.block_size);
    }
    let Some(gdt_off) = gdt_blk.checked_mul(bs) else {
        return Some(sb.block_size);
    };
    let Ok(gdt) = media.read_vec(gdt_off, gdt_bytes as usize) else {
        return Some(sb.block_size);
    };
    let ds = usize::from(sb.descriptor_size);
    let ino_sz = usize::from(sb.inode_size);
    let ipg = u64::from(sb.inodes_per_group);
    let mut scanned = 0u64;
    let mut backups_seen = 0usize;

    for g in 0..sb.groups.min(MAX_EXT_BACKUP_GROUPS as u64) {
        let Some(gd_start) = usize::try_from(g).ok().and_then(|gi| gi.checked_mul(ds)) else {
            break;
        };
        let Some(gd) = gdt.get(gd_start..gd_start.saturating_add(ds)) else {
            break;
        };
        let bg_flags = le16(gd, ext_l::BG_FLAGS).unwrap_or(0);
        if bg_flags & 0x0001 != 0 {
            continue; // BG_INODE_UNINIT
        }
        let lo = u64::from(le32(gd, ext_l::BG_INODE_TABLE).unwrap_or(0));
        let hi = if gd.len() >= 64 {
            u64::from(le32(gd, ext_l::BG_INODE_TABLE + ext_l::BG_HIGH_DELTA).unwrap_or(0))
        } else {
            0
        };
        let itable = (hi << 32) | lo;
        if itable == 0 || itable >= sb.block_count {
            continue;
        }
        let Some(itable_bytes) = ipg.checked_mul(ino_sz as u64) else {
            continue;
        };
        let Some(itable_off) = itable.checked_mul(bs) else {
            continue;
        };
        if itable_bytes > 32 * 1024 * 1024 || scanned >= MAX_DELETED_EXT_INODES {
            break;
        }
        let Ok(raw_table) = media.read_vec(itable_off, itable_bytes as usize) else {
            continue;
        };
        for rel in 0..ipg {
            if scanned >= MAX_DELETED_EXT_INODES {
                break;
            }
            scanned += 1;
            let Some(off) = usize::try_from(rel)
                .ok()
                .and_then(|r| r.checked_mul(ino_sz))
            else {
                break;
            };
            let Some(inode) = raw_table.get(off..off.saturating_add(ino_sz)) else {
                break;
            };
            let mode = le16(inode, ext_l::I_MODE).unwrap_or(0);
            let links = le16(inode, ext_l::I_LINKS).unwrap_or(0);
            let dtime = le32(inode, ext_l::I_DTIME).unwrap_or(0);
            if dtime == 0 || links != 0 || (mode & 0xf000) != 0x8000 {
                continue;
            }
            let flags = le32(inode, ext_l::I_FLAGS).unwrap_or(0);
            let mut seen = HashSet::new();
            let mut runs = Vec::new();
            ext_collect_inode_runs(media, &sb, inode, flags, &mut seen, &mut runs);
            for (phys, count) in runs {
                let Some(run_off) = phys.checked_mul(bs) else {
                    continue;
                };
                let run_len = count.saturating_mul(bs);
                if run_len > 0 && run_off.saturating_add(run_len) <= region_len {
                    intervals.push(Interval {
                        start: base.saturating_add(run_off),
                        end: base.saturating_add(run_off + run_len),
                        kind: CellKind::Deleted,
                        label: Some("Deleted file".to_owned()),
                        generic: false,
                    });
                }
            }
        }
        if g > 0 && sb.has_backup(g) {
            backups_seen += 1;
            if backups_seen >= MAX_EXT_BACKUP_GROUPS {
                break;
            }
        }
    }

    Some(sb.block_size)
}

fn ext_collect_inode_runs(
    media: &mut SliceReader<'_>,
    sb: &ExtSuperblock,
    inode: &[u8],
    flags: u32,
    seen: &mut HashSet<u64>,
    out: &mut Vec<(u64, u64)>,
) {
    let Ok(root) = field::<60>(inode, ext_l::I_BLOCK) else {
        return;
    };
    if flags & 0x80000 != 0 {
        ext_walk_extent_node(media, sb, &root, 0, true, seen, out);
    } else {
        for (slot, chunk) in root.as_chunks::<4>().0.iter().enumerate() {
            let ptr = u32::from_le_bytes(*chunk);
            if ptr == 0 {
                continue;
            }
            if slot < 12 {
                let blk = u64::from(ptr);
                if blk < sb.block_count {
                    out.push((blk, 1));
                }
            }
        }
    }
}

fn ext_walk_extent_node(
    media: &mut SliceReader<'_>,
    sb: &ExtSuperblock,
    node: &[u8],
    expected_depth: u16,
    is_root: bool,
    seen: &mut HashSet<u64>,
    out: &mut Vec<(u64, u64)>,
) {
    if le16(node, ext_l::EH_MAGIC).ok() != Some(0xf30a) {
        return;
    }
    let Ok(depth) = le16(node, ext_l::EH_DEPTH) else {
        return;
    };
    if depth > 5 || (!is_root && depth != expected_depth) {
        return;
    }
    let Ok(entries_count) = le16(node, ext_l::EH_ENTRIES).map(usize::from) else {
        return;
    };
    let Some(body) = node.get(ext_l::EH_BYTES..) else {
        return;
    };
    let bs = u64::from(sb.block_size);
    for e in body
        .as_chunks::<{ ext_l::EXTENT_BYTES }>()
        .0
        .iter()
        .take(entries_count)
    {
        if depth == 0 {
            let (Ok(raw_len), Ok(hi), Ok(lo)) = (
                le16(e, ext_l::EE_LEN),
                le16(e, ext_l::EE_HI),
                le32(e, ext_l::EE_LO),
            ) else {
                continue;
            };
            if raw_len > 32_768 || raw_len == 0 {
                continue;
            }
            let phys = (u64::from(hi) << 32) | u64::from(lo);
            if phys > 0 && phys.saturating_add(u64::from(raw_len)) <= sb.block_count {
                out.push((phys, u64::from(raw_len)));
            }
        } else {
            let (Ok(lo), Ok(hi)) = (le32(e, ext_l::EI_LO), le16(e, ext_l::EI_HI)) else {
                continue;
            };
            let child_blk = (u64::from(hi) << 32) | u64::from(lo);
            if child_blk == 0 || child_blk >= sb.block_count || !seen.insert(child_blk) {
                continue;
            }
            if let Some(off) = child_blk.checked_mul(bs)
                && let Ok(child) = media.read_vec(off, sb.block_size as usize)
            {
                ext_walk_extent_node(media, sb, &child, depth - 1, false, seen, out);
            }
        }
    }
}

fn enrich_fat(
    media: &mut SliceReader<'_>,
    base: u64,
    include_deleted: bool,
    intervals: &mut Vec<Interval>,
    warnings: &mut Vec<String>,
) -> Option<u32> {
    let g = fs_fat::boot::open(media, warnings).ok()?;
    let cb = u64::from(g.cluster_bytes);
    let is_exfat = g.kind == fs_fat::Kind::Exfat;

    // Label individual FAT copies (FAT1, FAT2, ...) or exFAT FAT precisely.
    for i in 0..u64::from(g.fat_copies) {
        let off = g.fat_offset.saturating_add(i.saturating_mul(g.fat_bytes));
        let lbl = if is_exfat {
            if i == 0 {
                "exFAT FAT".to_owned()
            } else {
                format!("exFAT FAT{}", i + 1)
            }
        } else {
            format!("FAT{}", i + 1)
        };
        if g.fat_bytes > 0 {
            intervals.push(Interval {
                start: base.saturating_add(off),
                end: base.saturating_add(off.saturating_add(g.fat_bytes)),
                kind: CellKind::Metadata,
                label: Some(lbl),
                generic: false,
            });
        }
    }
    if g.root_bytes > 0 {
        intervals.push(Interval {
            start: base.saturating_add(g.root_offset),
            end: base.saturating_add(g.root_offset.saturating_add(g.root_bytes)),
            kind: CellKind::Metadata,
            label: Some("FAT Root Dir".to_owned()),
            generic: false,
        });
    }

    if !is_exfat && !include_deleted {
        return Some(g.cluster_bytes);
    }

    let Ok(table) = fs_fat::table::Table::read(media, &g) else {
        return Some(g.cluster_bytes);
    };
    let (upcase, bitmap) = if is_exfat {
        match fs_fat::content::exfat_tables(media, &g, &table, warnings) {
            Ok((u, b)) => (u, b),
            Err(_) => (fs_fat::exfat::Upcase::ascii(), None),
        }
    } else {
        (fs_fat::exfat::Upcase::ascii(), None)
    };
    let used = |c: u32| match &bitmap {
        Some(b) => b.used(c),
        None => table.used(c),
    };
    if let Ok(tree) = fs_fat::walk::walk(media, &g, &table, &upcase, &used, &mut |_| Ok(())) {
        if is_exfat {
            for stream in &tree.bitmaps {
                let needed = stream.length.div_ceil(cb).max(1);
                let chain = table.chain(&g, stream.first_cluster, needed);
                for &(first, count) in &chain.runs {
                    if let Some(off) = g.cluster_offset(first) {
                        intervals.push(Interval {
                            start: base.saturating_add(off),
                            end: base.saturating_add(off + u64::from(count).saturating_mul(cb)),
                            kind: CellKind::Metadata,
                            label: Some("exFAT Bitmap".to_owned()),
                            generic: false,
                        });
                    }
                }
            }
        }
        if include_deleted {
            for node in &tree.deleted {
                if node.directory || node.size == 0 || !g.valid(node.first_cluster) {
                    continue;
                }
                let needed = node.size.div_ceil(cb).max(1);
                let runs = if is_exfat && node.no_fat_chain {
                    vec![(node.first_cluster, u32::try_from(needed).unwrap_or(0))]
                } else {
                    table.chain(&g, node.first_cluster, needed).runs
                };
                for (first, count) in runs {
                    if count == 0 {
                        continue;
                    }
                    if let Some(off) = g.cluster_offset(first) {
                        intervals.push(Interval {
                            start: base.saturating_add(off),
                            end: base.saturating_add(off + u64::from(count).saturating_mul(cb)),
                            kind: CellKind::Deleted,
                            label: Some("Deleted file".to_owned()),
                            generic: false,
                        });
                    }
                }
            }
        }
    }
    Some(g.cluster_bytes)
}

fn enrich_ntfs(
    media: &mut SliceReader<'_>,
    base: u64,
    _region_len: u64,
    include_deleted: bool,
    intervals: &mut Vec<Interval>,
    _warnings: &mut Vec<String>,
) -> Option<u32> {
    let progress = Progress::new(false);
    let mut vol = fs_ntfs::Volume::open(media, &progress).ok()?;
    let cb = u64::from(vol.geometry.cluster_bytes);

    // $UsnJrnl:$J stream as Journal.
    if let Some(usn) = vol.find_usn_j_stream(media)
        && usn.non_resident
    {
        for r in &usn.runs {
            if let Some(lcn) = r.lcn
                && let Some(off) = vol.geometry.cluster_offset(lcn)
            {
                intervals.push(Interval {
                    start: base.saturating_add(off),
                    end: base.saturating_add(off.saturating_add(r.length.saturating_mul(cb))),
                    kind: CellKind::Journal,
                    label: Some("$UsnJrnl".to_owned()),
                    generic: false,
                });
            }
        }
    }

    if include_deleted {
        for plan in &vol.plans {
            if plan.is_live || !plan.non_resident {
                continue;
            }
            for r in &plan.runs {
                if let Some(lcn) = r.lcn
                    && let Some(off) = vol.geometry.cluster_offset(lcn)
                {
                    intervals.push(Interval {
                        start: base.saturating_add(off),
                        end: base.saturating_add(off.saturating_add(r.length.saturating_mul(cb))),
                        kind: CellKind::Deleted,
                        label: Some("Deleted file".to_owned()),
                        generic: false,
                    });
                }
            }
        }
    }

    let _ = ntfs_l::MFT_REC_MFT;
    Some(vol.geometry.cluster_bytes)
}

fn enrich_hfs(
    media: &mut SliceReader<'_>,
    base: u64,
    intervals: &mut Vec<Interval>,
    warnings: &mut Vec<String>,
) -> Option<u32> {
    let vh = hfs::open_volume_header(media, warnings).ok()?;
    if vh.journaled
        && vh.journal_info_block != 0
        && let Some(jib_off) = vh.block_byte_offset(vh.journal_info_block)
        && let Ok(jib) = media.read_vec(jib_off, hfs_l::JIB_SIZE)
    {
        let flags = u32::from_be_bytes([jib[0], jib[1], jib[2], jib[3]]);
        if flags & hfs_l::JIB_IN_FS != 0 && flags & hfs_l::JIB_ON_OTHER_DEVICE == 0 {
            let j_rel = jib
                .get(hfs_l::JIB_OFFSET..hfs_l::JIB_OFFSET + 8)
                .and_then(|s| s.try_into().ok())
                .map(u64::from_be_bytes)
                .unwrap_or(0);
            let j_size = jib
                .get(hfs_l::JIB_SIZE_FIELD..hfs_l::JIB_SIZE_FIELD + 8)
                .and_then(|s| s.try_into().ok())
                .map(u64::from_be_bytes)
                .unwrap_or(0);
            if j_size > 0 && j_rel.saturating_add(j_size) <= vh.volume_len {
                let abs = base.saturating_add(vh.volume_offset).saturating_add(j_rel);
                intervals.push(Interval {
                    start: abs,
                    end: abs.saturating_add(j_size),
                    kind: CellKind::Journal,
                    label: Some("HFS+ Journal".to_owned()),
                    generic: false,
                });
            }
        }
    }
    Some(vh.block_size)
}

fn enrich_xfs(
    media: &mut SliceReader<'_>,
    base: u64,
    intervals: &mut Vec<Interval>,
    _warnings: &mut Vec<String>,
) -> Option<u32> {
    let vol = fs_xfs::Volume::open(media).ok()?;
    let bs = u64::from(vol.sb.blocksize);
    for node in &vol.live {
        for ext in &node.extents {
            if ext.unwritten || ext.blockcount == 0 {
                continue;
            }
            if let Some(off) = vol.sb.fsblock_to_byte(ext.startblock) {
                intervals.push(Interval {
                    start: base.saturating_add(off),
                    end: base.saturating_add(off.saturating_add(ext.blockcount.saturating_mul(bs))),
                    kind: CellKind::Used,
                    label: Some("XFS Allocated".to_owned()),
                    generic: true,
                });
            }
        }
    }
    Some(vol.sb.blocksize)
}

fn enrich_btrfs(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    intervals: &mut Vec<Interval>,
) -> Option<u32> {
    let sbs = fs_btrfs::superblock::load_all(media);
    if sbs.is_empty() {
        return None;
    }
    let mut block_size = None;
    for (idx, sb) in sbs.iter().enumerate() {
        if block_size.is_none() {
            block_size = Some(sb.sectorsize);
        }
        let lbl = if idx == 0 {
            "Btrfs Superblock"
        } else {
            "Btrfs Superblock Mirror"
        };
        let off = base.saturating_add(sb.physical_addr);
        intervals.push(Interval {
            start: off,
            end: off.saturating_add(fs_btrfs::layout::SB_SIZE as u64),
            kind: CellKind::Metadata,
            label: Some(lbl.to_owned()),
            generic: false,
        });
    }
    // Use chunk tree stripes to highlight active chunk regions (metadata/system vs data).
    let progress = Progress::new(false);
    if let Ok(vol) = fs_btrfs::volume::Volume::open_with_options(media, &progress, false) {
        for chunk in vol.chunks.all_chunks() {
            let is_meta = (chunk.chunk_type & 0x06) != 0; // BLOCK_GROUP_SYSTEM (2) | METADATA (4)
            let kind = if is_meta {
                CellKind::Metadata
            } else {
                CellKind::Used
            };
            let lbl = if is_meta {
                "Btrfs Chunk Metadata"
            } else {
                "Btrfs Data Chunk"
            };
            for stripe in &chunk.stripes {
                if stripe.offset < region_len && chunk.length > 0 {
                    let end = stripe.offset.saturating_add(chunk.length).min(region_len);
                    intervals.push(Interval {
                        start: base.saturating_add(stripe.offset),
                        end: base.saturating_add(end),
                        kind,
                        label: Some(lbl.to_owned()),
                        generic: !is_meta,
                    });
                }
            }
        }
    }
    block_size
}

fn enrich_f2fs(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    intervals: &mut Vec<Interval>,
) -> Option<u32> {
    let sb = fs_f2fs::superblock::Superblock::read(media).ok()?;
    let bs = u64::from(sb.block_size);
    let seg_bytes = u64::from(sb.blocks_per_seg).saturating_mul(bs);

    for (off, len, lbl) in [
        (
            fs_f2fs::layout::SB0_OFFSET,
            fs_f2fs::layout::SB_SIZE as u64,
            "F2FS Superblock",
        ),
        (
            fs_f2fs::layout::SB1_OFFSET,
            fs_f2fs::layout::SB_SIZE as u64,
            "F2FS Backup Superblock",
        ),
        (
            u64::from(sb.cp_blkaddr).saturating_mul(bs),
            u64::from(sb.segment_count_ckpt).saturating_mul(seg_bytes),
            "F2FS Checkpoint",
        ),
        (
            u64::from(sb.sit_blkaddr).saturating_mul(bs),
            u64::from(sb.segment_count_sit).saturating_mul(seg_bytes),
            "F2FS SIT",
        ),
        (
            u64::from(sb.nat_blkaddr).saturating_mul(bs),
            u64::from(sb.segment_count_nat).saturating_mul(seg_bytes),
            "F2FS NAT",
        ),
        (
            u64::from(sb.ssa_blkaddr).saturating_mul(bs),
            u64::from(sb.segment_count_ssa).saturating_mul(seg_bytes),
            "F2FS SSA",
        ),
    ] {
        if len > 0 && off < region_len {
            intervals.push(Interval {
                start: base.saturating_add(off),
                end: base.saturating_add(off.saturating_add(len).min(region_len)),
                kind: CellKind::Metadata,
                label: Some(lbl.to_owned()),
                generic: false,
            });
        }
    }

    if let Ok(cps) = fs_f2fs::checkpoint::read_dual(media, &sb) {
        let mut tables = fs_f2fs::nat_sit::SnapshotTables::from_checkpoint(&cps.current);
        let segs = sb.segment_count_main.min(MAX_F2FS_SIT_SEGMENTS);
        for segno in 0..segs {
            let Some(sit) = tables.lookup_sit(media, &sb, segno) else {
                continue;
            };
            if sit.valid_blocks == 0 {
                continue;
            }
            let seg_blk = u64::from(sb.main_blkaddr)
                .saturating_add(u64::from(segno).saturating_mul(u64::from(sb.blocks_per_seg)));
            let mut run_start: Option<u64> = None;
            let mut run_len = 0u64;
            for blkoff in 0..sb.blocks_per_seg as usize {
                if sit.is_valid(blkoff) {
                    match run_start {
                        Some(_) => run_len += 1,
                        None => {
                            run_start = Some(seg_blk.saturating_add(blkoff as u64));
                            run_len = 1;
                        }
                    }
                } else if let Some(rs) = run_start.take() {
                    let off = rs.saturating_mul(bs);
                    let len = run_len.saturating_mul(bs);
                    intervals.push(Interval {
                        start: base.saturating_add(off),
                        end: base.saturating_add(off.saturating_add(len).min(region_len)),
                        kind: CellKind::Used,
                        label: Some("F2FS Valid Block".to_owned()),
                        generic: true,
                    });
                    run_len = 0;
                }
            }
            if let Some(rs) = run_start {
                let off = rs.saturating_mul(bs);
                let len = run_len.saturating_mul(bs);
                intervals.push(Interval {
                    start: base.saturating_add(off),
                    end: base.saturating_add(off.saturating_add(len).min(region_len)),
                    kind: CellKind::Used,
                    label: Some("F2FS Valid Block".to_owned()),
                    generic: true,
                });
            }
        }
    }
    Some(sb.block_size)
}

fn enrich_zfs(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    intervals: &mut Vec<Interval>,
) {
    let mut hdr = [0u8; 4];
    for (idx, off) in fs_zfs::layout::label_offsets(region_len)
        .into_iter()
        .enumerate()
    {
        let Some(nv_off) = off.checked_add(fs_zfs::layout::VDEV_LABEL_NV_OFF) else {
            continue;
        };
        if nv_off.saturating_add(fs_zfs::layout::VDEV_LABEL_NV_SIZE as u64) > region_len {
            continue;
        }
        if media.read_exact(nv_off, &mut hdr).is_ok()
            && hdr[0] == 1
            && hdr[1] <= 1
            && let Ok(nv) = media.read_vec(nv_off, fs_zfs::layout::VDEV_LABEL_NV_SIZE)
            && let Ok(parsed) = fs_zfs::nvlist::parse_packed_nvlist(&nv)
            && parsed.contains_key("pool_guid")
            && parsed.contains_key("vdev_tree")
        {
            let abs = base.saturating_add(off);
            intervals.push(Interval {
                start: abs,
                end: abs.saturating_add(fs_zfs::layout::VDEV_LABEL_SIZE.min(region_len - off)),
                kind: CellKind::Metadata,
                label: Some(format!("ZFS Vdev Label L{idx}")),
                generic: false,
            });
        }
    }
}

/// Read up to `len` bytes at `offset` strictly read-only and format a classic 16-byte-per-row
/// Hex + ASCII dump with smart structural header annotations.
///
/// Tolerates unreadable sectors by setting `unreadable = true` and emitting a diagnostic
/// annotation rather than aborting.
pub fn read_sector_hex(reader: &BlockReader, offset: u64, len: usize) -> Result<HexDump> {
    let total_bytes = reader.length;
    let sector_size = reader.sector_size().max(512);
    let clamped_off = offset.min(total_bytes);
    let req_len = len.min(MAX_HEX_DUMP_BYTES);
    let avail = total_bytes.saturating_sub(clamped_off);
    let read_len = usize::try_from(avail.min(req_len as u64)).unwrap_or(0);
    let lba = clamped_off / u64::from(sector_size);

    let mut buf = vec![0u8; read_len];
    let mut unreadable = false;
    let mut annotations = Vec::new();

    if read_len > 0 && reader.read_shared(clamped_off, &mut buf).is_err() {
        unreadable = true;
        // Try reading sector-by-sector so healthy neighbors remain visible.
        let sec = usize::try_from(sector_size).unwrap_or(512);
        let mut pos = 0usize;
        while pos < read_len {
            let chunk = (read_len - pos).min(sec);
            let target = &mut buf[pos..pos + chunk];
            if reader
                .read_shared(clamped_off.saturating_add(pos as u64), target)
                .is_err()
            {
                target.fill(0);
            }
            pos += chunk;
        }
        annotations.push("Unreadable sector (I/O error)".to_owned());
    }

    if !unreadable {
        detect_header_annotations(&buf, &mut annotations);
    }

    let mut rows = Vec::with_capacity(read_len.div_ceil(16));
    for (i, chunk) in buf.chunks(16).enumerate() {
        let row_off = clamped_off.saturating_add((i * 16) as u64);
        let hex = format_hex_row(chunk);
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        rows.push(HexRow {
            offset: row_off,
            bytes: chunk.to_vec(),
            hex,
            ascii,
        });
    }

    Ok(HexDump {
        offset: clamped_off,
        length: read_len,
        total_bytes,
        sector_size,
        lba,
        annotations,
        rows,
        unreadable,
    })
}

fn format_hex_row(chunk: &[u8]) -> String {
    let mut out = String::with_capacity(48);
    for i in 0..16usize {
        if i == 8 {
            out.push(' ');
        }
        if i > 0 {
            out.push(' ');
        }
        if let Some(&b) = chunk.get(i) {
            out.push_str(&format!("{b:02X}"));
        } else {
            out.push_str("  ");
        }
    }
    out
}

/// Inspect `buf` for well-known partition-table and filesystem header signatures.
pub(crate) fn detect_header_annotations(buf: &[u8], out: &mut Vec<String>) {
    if buf.get(..8) == Some(b"EFI PART") {
        let current_lba = buf
            .get(24..32)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes);
        if current_lba == Some(1) {
            out.push("GPT Primary Header (EFI PART)".to_owned());
        } else {
            out.push("GPT Header (EFI PART)".to_owned());
        }
    }

    if buf.len() >= 512 && buf.get(510..512) == Some(&[0x55, 0xaa]) {
        if buf.get(3..11) == Some(b"NTFS    ") {
            out.push("NTFS VBR (0x55AA)".to_owned());
        } else if buf.get(3..11) == Some(b"EXFAT   ") {
            out.push("exFAT VBR (0x55AA)".to_owned());
        } else if buf.get(82..90) == Some(b"FAT32   ") {
            out.push("FAT32 VBR (0x55AA)".to_owned());
        } else if buf.get(54..62) == Some(b"FAT16   ") {
            out.push("FAT16 VBR (0x55AA)".to_owned());
        } else if buf.get(54..62) == Some(b"FAT12   ") {
            out.push("FAT12 VBR (0x55AA)".to_owned());
        } else if fs_fat::probe(buf).is_some() {
            out.push("FAT VBR (0x55AA)".to_owned());
        } else {
            let protective = (0..4usize).any(|i| buf.get(446 + i * 16 + 4) == Some(&0xee));
            if protective {
                out.push("Protective MBR (0x55AA)".to_owned());
            } else {
                out.push("MBR Boot Sector (0x55AA)".to_owned());
            }
        }
    }

    // Ext2/3/4 superblock at +0x400 inside a boot block, or directly at offset 0 of the buffer.
    if buf.len() >= 1024 + 0x3a && buf.get(1024 + 0x38..1024 + 0x3a) == Some(&[0x53, 0xef]) {
        if looks_like_ext_sb(&buf[1024..]) {
            out.push("Ext Superblock at +0x400 (0xEF53)".to_owned());
        }
    } else if buf.len() >= 0x3a
        && buf.get(0x38..0x3a) == Some(&[0x53, 0xef])
        && looks_like_ext_sb(buf)
    {
        out.push("Ext Superblock (0xEF53)".to_owned());
    }

    // HFS+ / HFSX Volume Header at +0x400 or directly at start.
    if buf.len() >= 1024 + 44 && matches!(buf.get(1024..1026), Some(b"H+" | b"HX")) {
        let label = if buf.get(1024..1026) == Some(b"HX") {
            "HFSX Volume Header at +0x400"
        } else {
            "HFS+ Volume Header at +0x400"
        };
        out.push(label.to_owned());
    } else if buf.len() >= 44 && matches!(buf.get(..2), Some(b"H+" | b"HX")) {
        let blk = u32::from_be_bytes([buf[40], buf[41], buf[42], buf[43]]);
        if blk >= 512 && blk.is_power_of_two() {
            let label = if buf.get(..2) == Some(b"HX") {
                "HFSX Volume Header"
            } else {
                "HFS+ Volume Header"
            };
            out.push(label.to_owned());
        }
    }

    if buf.get(..4) == Some(b"XFSB") {
        out.push("XFS Superblock (XFSB)".to_owned());
    }

    if buf.get(0x40..0x48) == Some(b"_BHRfS_M") {
        out.push("Btrfs Superblock (_BHRfS_M)".to_owned());
    }

    if buf.get(..4) == Some(b"FILE")
        && let (Some(usa_off), Some(usa_cnt)) = (
            buf.get(4..6)
                .and_then(|s| s.try_into().ok())
                .map(u16::from_le_bytes),
            buf.get(6..8)
                .and_then(|s| s.try_into().ok())
                .map(u16::from_le_bytes),
        )
        && usa_off >= 0x2a
        && usa_cnt >= 2
    {
        out.push("NTFS MFT Record (FILE)".to_owned());
    }

    if buf.get(..4) == Some(b"INDX") {
        out.push("NTFS Index Record (INDX)".to_owned());
    }

    if buf.get(..4) == Some(&[0xc0, 0x3b, 0x39, 0x98]) {
        out.push("JBD2 Journal Block".to_owned());
    }

    if (buf.len() >= 1028 && buf.get(1024..1028) == Some(&[0x10, 0x20, 0xf5, 0xf2]))
        || buf.get(..4) == Some(&[0x10, 0x20, 0xf5, 0xf2])
    {
        out.push("F2FS Superblock".to_owned());
    }
}

fn looks_like_ext_sb(sb: &[u8]) -> bool {
    let inodes = sb
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0);
    let blocks = sb
        .get(4..8)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0);
    let log_bs = sb
        .get(0x18..0x1c)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(u32::MAX);
    inodes > 0 && blocks > 0 && log_bs <= 6
}

// ---------------------------------------------------------------------------
// CLI (`necrofs map`)
// ---------------------------------------------------------------------------

/// CLI arguments for `necrofs map` (strictly read-only, permitted in `--agent` mode).
#[cfg(feature = "cli")]
#[derive(clap::Args)]
pub(crate) struct MapArgs {
    /// Disk, partition, raw image, or supported container image. Opened strictly read-only.
    #[arg(long)]
    pub source: PathBuf,
    /// Read only this partition number from the disk's MBR or GPT table.
    #[arg(long, conflicts_with_all = ["offset", "length"])]
    pub partition: Option<u32>,
    /// Start reading at this byte offset inside --source.
    #[arg(long)]
    pub offset: Option<u64>,
    /// Byte length to inspect starting at --offset.
    #[arg(long, requires = "offset")]
    pub length: Option<u64>,
    /// Attach a verified NFOVL001 shadow repair overlay read-only without modifying --source.
    #[arg(long, value_name = "PATH")]
    pub overlay: Option<PathBuf>,
    /// Optional GNU-ddrescue-compatible mapfile flagging bad/untrimmed/unscraped sectors.
    #[arg(long, value_name = "RESCUE.map")]
    pub mapfile: Option<PathBuf>,
    /// Grid width in columns (1..=256).
    #[arg(long, default_value_t = 64)]
    pub width: usize,
    /// Grid height in rows (1..=128).
    #[arg(long, default_value_t = 16)]
    pub height: usize,
    /// Start byte offset of the zoom window inside the selected region.
    #[arg(long)]
    pub zoom_start: Option<u64>,
    /// Byte length of the zoom window inside the selected region.
    #[arg(long)]
    pub zoom_len: Option<u64>,
    /// Perform a fast read-only pass to highlight recoverable deleted file candidates ('D').
    #[arg(long)]
    pub include_deleted: bool,
    /// Dump this LBA (decimal) or byte offset (0x-prefixed hex or B-suffixed) in Hex+ASCII.
    #[arg(long, value_name = "LBA_OR_OFFSET")]
    pub sector: Option<String>,
    /// Number of bytes to dump with --sector (defaults to one sector, max 65536).
    #[arg(long)]
    pub bytes: Option<usize>,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "cli")]
#[derive(Serialize)]
struct MapCliOutput {
    #[serde(flatten)]
    map: SectorMapReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    hex: Option<HexDump>,
}

#[cfg(feature = "cli")]
fn parse_sector_arg(raw: &str, sector_size: u32) -> Result<u64> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| Error::Usage(format!("invalid hex byte offset for --sector: {raw}")));
    }
    if let Some(b) = s.strip_suffix('B').or_else(|| s.strip_suffix('b')) {
        return b
            .parse::<u64>()
            .map_err(|_| Error::Usage(format!("invalid byte offset for --sector: {raw}")));
    }
    let lba = s
        .parse::<u64>()
        .map_err(|_| Error::Usage(format!("invalid LBA or offset for --sector: {raw}")))?;
    lba.checked_mul(u64::from(sector_size.max(512)))
        .ok_or_else(|| Error::Usage(format!("--sector LBA overflows byte offset: {raw}")))
}

#[cfg(feature = "cli")]
pub(crate) fn run(args: MapArgs, output: crate::agent::Output) -> Result<()> {
    use std::io::IsTerminal;

    let sel = disk::Selection {
        partition: args.partition,
        offset: args.offset,
        length: args.length,
        overlay: args.overlay.clone(),
        ..disk::Selection::default()
    };

    // Open un-narrowed first so a whole-disk rescue mapfile validates even with --partition.
    let (mut source, mut reader) = disk::Selection::open_all(&args.source)?;
    if let Some(ov_path) = args.overlay.as_deref() {
        reader.attach_overlay(ov_path)?;
    }

    let raw_len = reader.length;
    let raw_map_bad = if let Some(map_path) = args.mapfile.as_deref() {
        let rm = RescueMap::load(map_path, raw_len)?;
        Some(
            rm.ranges
                .into_iter()
                .filter_map(|r| {
                    let lbl = match r.status {
                        BlockStatus::BadSector => "Bad sector (mapfile)",
                        BlockStatus::NonTrimmed => "Non-trimmed (mapfile)",
                        BlockStatus::NonScraped => "Non-scraped (mapfile)",
                        BlockStatus::NonTried | BlockStatus::Finished => return None,
                    };
                    Some((r.offset, r.end(), Some(lbl.to_owned())))
                })
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };

    let (region_start, region_len) = if sel.partition.is_some() || sel.offset.is_some() {
        let Some((s, l)) = sel.locate(&reader)? else {
            return Err(Error::Region("could not locate requested region".into()));
        };
        source.select(s, l)?;
        reader.narrow(s, l)?;
        (s, l)
    } else {
        (0, raw_len)
    };

    let shifted_bad: Vec<(u64, u64, Option<String>)> = match raw_map_bad {
        Some(items) => items
            .into_iter()
            .filter_map(|(st, en, lbl)| {
                let r_end = region_start.saturating_add(region_len);
                let lo = st.max(region_start);
                let hi = en.min(r_end);
                (hi > lo).then(|| (lo - region_start, hi - region_start, lbl))
            })
            .collect(),
        None => Vec::new(),
    };

    let map_opts = SectorMapOptions {
        cols: args.width,
        rows: args.height,
        view_start: args.zoom_start,
        view_len: args.zoom_len,
        mapfile: None,
        include_deleted: args.include_deleted,
        sector_size: None,
    };
    let source_label = args.source.display().to_string();
    let report = build_sector_map_with_extra_bad(&reader, &source_label, &map_opts, &shifted_bad)?;

    let hex = match args.sector.as_deref() {
        Some(spec) => {
            let off = parse_sector_arg(spec, report.sector_size)?;
            let len = args.bytes.unwrap_or(report.sector_size as usize);
            Some(read_sector_hex(&reader, off, len)?)
        }
        None => None,
    };

    if args.json || output.agent {
        let payload = MapCliOutput { map: report, hex };
        return output.report(&payload);
    }

    let use_color = std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let rendered = render_cli_map(&report, hex.as_ref(), use_color);
    output.text(&rendered)
}

#[cfg(feature = "cli")]
fn ansi_color(kind: CellKind) -> &'static str {
    match kind {
        CellKind::Bad => "\x1b[1;37;41m",
        CellKind::Metadata => "\x1b[1;36m",
        CellKind::Journal => "\x1b[1;35m",
        CellKind::Deleted => "\x1b[1;33m",
        CellKind::Used => "\x1b[32m",
        CellKind::Free => "\x1b[90m",
    }
}

#[cfg(feature = "cli")]
fn render_cli_map(report: &SectorMapReport, hex: Option<&HexDump>, color: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Sector Map: {} ({} bytes, sector {} B, block {} B, table: {}, fs: {})\n",
        report.source,
        report.total_bytes,
        report.sector_size,
        report.block_size,
        report.table_kind,
        if report.filesystems.is_empty() {
            "none".to_owned()
        } else {
            report.filesystems.join(", ")
        }
    ));
    out.push_str(&format!(
        "View: 0x{:08X}..0x{:08X} ({} bytes, {} bytes/cell, {}x{})\n",
        report.view_start,
        report.view_start.saturating_add(report.view_len),
        report.view_len,
        report.bytes_per_cell,
        report.cols,
        report.rows
    ));

    // Classic NDD Legend + Summary.
    out.push_str("Legend: ");
    for (i, kind) in CellKind::LEGEND_ORDER.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        let g = kind.ascii_glyph();
        if color {
            out.push_str(ansi_color(*kind));
            out.push(g);
            out.push_str("\x1b[0m=");
        } else {
            out.push(g);
            out.push('=');
        }
        out.push_str(kind.label());
    }
    out.push('\n');

    out.push_str(&format!(
        "Summary: B={} ({:.1}%)  M={} ({:.1}%)  J={} ({:.1}%)  D={} ({:.1}%)  U={} ({:.1}%)  .={} ({:.1}%)\n",
        report.summary.bad.cells,
        report.summary.bad.percent,
        report.summary.metadata.cells,
        report.summary.metadata.percent,
        report.summary.journal.cells,
        report.summary.journal.percent,
        report.summary.deleted.cells,
        report.summary.deleted.percent,
        report.summary.used.cells,
        report.summary.used.percent,
        report.summary.free.cells,
        report.summary.free.percent,
    ));

    out.push_str(&format!("         +{}+\n", "-".repeat(report.cols)));
    for row in report.cells.chunks(report.cols) {
        let row_start = row.first().map_or(report.view_start, |c| c.start_byte);
        out.push_str(&format!("{row_start:08X} |"));
        for cell in row {
            let g = cell.kind.ascii_glyph();
            if color {
                out.push_str(ansi_color(cell.kind));
                out.push(g);
                out.push_str("\x1b[0m");
            } else {
                out.push(g);
            }
        }
        if row.len() < report.cols {
            out.push_str(&" ".repeat(report.cols - row.len()));
        }
        out.push_str("|\n");
    }
    out.push_str(&format!("         +{}+\n", "-".repeat(report.cols)));

    if let Some(dump) = hex {
        out.push('\n');
        out.push_str(&format!(
            "Hex Dump: offset 0x{:08X} (LBA {}), {} bytes",
            dump.offset, dump.lba, dump.length
        ));
        if dump.unreadable {
            out.push_str(" [UNREADABLE]");
        }
        out.push('\n');
        if !dump.annotations.is_empty() {
            out.push_str(&format!("Header: {}\n", dump.annotations.join("; ")));
        }
        for row in &dump.rows {
            out.push_str(&format!(
                "{:08X}  {}  |{}|\n",
                row.offset, row.hex, row.ascii
            ));
        }
    }
    if !report.warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &report.warnings {
            out.push_str(&format!("  - {w}\n"));
        }
    }
    out
}
