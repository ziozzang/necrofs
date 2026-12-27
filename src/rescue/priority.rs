//! Filesystem-aware priority range planner for `necrofs image rescue`.
//!
//! Probes partition tables (GPT primary/backup, MBR/EBR) and supported filesystems
//! (Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, XFS) strictly read-only without
//! invoking bad-sector sleep/retry loops. Unreadable headers degrade gracefully to
//! warnings so imaging still proceeds.

use crate::{
    clone,
    disk::{self, FsKind, Origin, ReadAt, TableKind},
    error::{Error, Result},
    fs_ext::{
        dirent as ext_dirent,
        layout::{self as ext_l, field, le16, le32},
        superblock::{BACKUP_PROBE_GROUPS, Superblock as ExtSuperblock},
    },
    fs_fat,
    fs_mac::{
        self,
        hfs::{self, catalog as hfs_catalog},
        layout::hfs as hfs_l,
    },
    fs_ntfs::{self, layout as ntfs_l},
    fs_xfs,
    match_path::path_matches,
    progress::Progress,
    safety::reader::BlockReader,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

const MAX_DIRS: usize = 65_536;
const MAX_DEPTH: usize = 128;
const MAX_EXT_BACKUP_GROUPS: usize = 64;
const MAX_EXT_EXTRA_DIR_BLOCKS: usize = 256;
const MAX_XFS_AGS: u32 = 1024;
const MAX_GPT_TABLE_BYTES: u64 = 1 << 20;

/// User-selected priority rescue strategy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
pub enum PriorityMode {
    /// Rescue partition tables and filesystem metadata first (default).
    #[default]
    Metadata,
    /// Rescue core metadata, then files matching `--only`, then journals.
    Files,
    /// Rescue metadata, optional `--only` files, then live allocated blocks.
    Allocated,
    /// Skip Phase 0 and copy sequentially from offset 0.
    None,
}

/// Priority tier assigned to each planned range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PriorityTier {
    /// Partition tables, superblocks/VBRs, BGDT/inode tables, FATs, `$MFT`, Catalog/Extents, AG headers, journals.
    Metadata = 1,
    /// Exact ancestor directory blocks, map blocks, and data extents of files matching `--only`.
    Files = 2,
    /// Live allocated blocks/clusters from the filesystem allocation bitmap.
    Allocated = 3,
}

/// One ordered byte interval queued for Phase 0 priority rescue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityRange {
    pub offset: u64,
    pub length: u64,
    pub tier: PriorityTier,
    pub label: String,
}

/// Ordered priority plan returned by [`plan_with_reader`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityPlan {
    pub ranges: Vec<PriorityRange>,
    pub table_kind: String,
    pub filesystems: Vec<String>,
    pub matched_files: Vec<String>,
    pub warnings: Vec<String>,
}

/// Shared read-only slice adapter backed by `BlockReader::read_shared` (no retry/sleep/mutation).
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
            .ok_or_else(|| Error::Invalid("priority read offset overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("priority read past region end".into()));
        }
        let abs = self
            .base
            .checked_add(offset)
            .ok_or_else(|| Error::Invalid("priority read base overflow".into()))?;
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
            .ok_or_else(|| Error::Invalid("priority read offset overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("priority read past region end".into()));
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

#[derive(Default)]
struct Buckets {
    meta_core: Vec<(u64, u64, &'static str)>,
    files: Vec<(u64, u64, &'static str)>,
    meta_dirs: Vec<(u64, u64, &'static str)>,
    meta_journal: Vec<(u64, u64, &'static str)>,
    allocated: Vec<(u64, u64, &'static str)>,
    matched_files: Vec<String>,
    warnings: Vec<String>,
}

/// Build an ordered, sector-aligned, deduplicated priority plan for `reader`.
///
/// Always strictly read-only. Tolerates unreadable sectors inside headers/tables by recording
/// warnings rather than aborting the rescue.
pub fn plan_with_reader(
    reader: &BlockReader,
    mode: PriorityMode,
    only: &[String],
    used_only: bool,
    sector_size: u32,
) -> PriorityPlan {
    let source_len = reader.length;
    if mode == PriorityMode::None || source_len == 0 {
        return PriorityPlan {
            table_kind: "none".to_owned(),
            ..PriorityPlan::default()
        };
    }

    let sector = u64::from(sector_size.max(512));
    let mut buckets = Buckets::default();
    let want_files = !only.is_empty() && mode != PriorityMode::None;
    let want_allocated = used_only || mode == PriorityMode::Allocated;

    // 1. Partition tables (GPT primary/backup, MBR/EBR) without 64 MiB deep carving.
    let opts = disk::Options {
        sector_size: Some(sector_size.max(512)),
        search_bytes: 0,
        ..disk::Options::default()
    };
    let layout = disk::layout(reader, &opts, &mut |_, _| Ok(()));
    let (table_kind, regions) = match layout {
        Ok(l) => {
            let tk = l.table;
            let regs = l.regions;
            for n in l.notes {
                buckets.warnings.push(n);
            }
            (tk, regs)
        }
        Err(e) => {
            buckets
                .warnings
                .push(format!("PRIORITY_PROBE_FAILED partition probe: {e}"));
            (TableKind::None, Vec::new())
        }
    };

    collect_partition_table_ranges(reader, source_len, sector, table_kind, &mut buckets);

    let mut filesystems = Vec::new();
    let target_regions: Vec<(u64, u64, FsKind)> = if table_kind == TableKind::None {
        let whole_fs = regions
            .iter()
            .find(|r| r.origin == Origin::Whole)
            .map_or(FsKind::Unknown, |r| r.fs);
        vec![(0, source_len, whole_fs)]
    } else {
        regions
            .iter()
            .filter(|r| matches!(r.origin, Origin::Gpt(_) | Origin::Mbr(_)))
            .map(|r| (r.start, r.len, r.fs))
            .collect()
    };

    for (start, len, fs_hint) in target_regions {
        if start >= source_len || len == 0 {
            continue;
        }
        let clamped_len = len.min(source_len - start);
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

        match fs_kind {
            FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => {
                ext_priority(
                    &mut media,
                    start,
                    clamped_len,
                    only,
                    want_files,
                    &mut buckets,
                );
            }
            FsKind::Fat(_) => {
                fat_priority(
                    &mut media,
                    start,
                    clamped_len,
                    only,
                    want_files,
                    &mut buckets,
                );
            }
            FsKind::Ntfs => {
                ntfs_priority(
                    &mut media,
                    start,
                    clamped_len,
                    only,
                    want_files,
                    &mut buckets,
                );
            }
            FsKind::Mac(fs_mac::MacKind::HfsPlus | fs_mac::MacKind::HfsX) => {
                hfs_priority(
                    &mut media,
                    start,
                    clamped_len,
                    only,
                    want_files,
                    &mut buckets,
                );
            }
            FsKind::Xfs => {
                xfs_priority(
                    &mut media,
                    start,
                    clamped_len,
                    only,
                    want_files,
                    &mut buckets,
                );
            }
            _ => {
                // Still prioritize the leading 64 KiB of unrecognized/other partitions so
                // their headers and superblocks are preserved early.
                let head = clamped_len.min(64 * 1024);
                buckets.meta_core.push((start, head, "region_head"));
            }
        }

        if want_allocated {
            let map = clone::allocated_ranges(reader, start, clamped_len);
            if map.exact_bitmap {
                for r in map.ranges {
                    buckets.allocated.push((r.offset, r.length, "allocated"));
                }
            } else {
                buckets.warnings.extend(map.warnings);
            }
        }
    }

    buckets.matched_files.sort();
    buckets.matched_files.dedup();

    // Order: core metadata -> targeted files -> journals -> allocated blocks.
    // Subtract already-claimed intervals so Phase 0 never schedules duplicate ranges.
    let mut claimed: Vec<(u64, u64)> = Vec::new();
    let mut ranges = Vec::new();

    for (raw, tier) in [
        (buckets.meta_core, PriorityTier::Metadata),
        (buckets.files, PriorityTier::Files),
        (buckets.meta_dirs, PriorityTier::Metadata),
        (buckets.meta_journal, PriorityTier::Metadata),
        (buckets.allocated, PriorityTier::Allocated),
    ] {
        let mut normalized = Vec::with_capacity(raw.len());
        for (off, len, label) in raw {
            if let Some((a_off, a_len)) = align_outward(off, len, sector, source_len) {
                normalized.push((a_off, a_len, label));
            }
        }
        normalized.sort_by_key(|&(off, len, _)| (off, std::cmp::Reverse(len)));
        for (off, len, label) in normalized {
            let end = off.saturating_add(len);
            for (free_start, free_end) in subtract_claimed(off, end, &claimed) {
                insert_claimed(&mut claimed, free_start, free_end);
                ranges.push(PriorityRange {
                    offset: free_start,
                    length: free_end - free_start,
                    tier,
                    label: label.to_owned(),
                });
            }
        }
    }

    PriorityPlan {
        ranges,
        table_kind: table_kind.name().to_owned(),
        filesystems,
        matched_files: buckets.matched_files,
        warnings: buckets.warnings,
    }
}

fn align_outward(offset: u64, length: u64, sector: u64, source_len: u64) -> Option<(u64, u64)> {
    if length == 0 || offset >= source_len {
        return None;
    }
    let end = offset.saturating_add(length).min(source_len);
    let aligned_start = (offset / sector) * sector;
    let aligned_end = end.div_ceil(sector).saturating_mul(sector).min(source_len);
    (aligned_end > aligned_start).then_some((aligned_start, aligned_end - aligned_start))
}

fn subtract_claimed(start: u64, end: u64, claimed: &[(u64, u64)]) -> Vec<(u64, u64)> {
    if start >= end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = start;
    let idx = claimed.partition_point(|&(_, c_end)| c_end <= start);
    for &(c_start, c_end) in claimed.get(idx..).unwrap_or(&[]) {
        if c_start >= end {
            break;
        }
        if c_start > cur {
            out.push((cur, c_start));
        }
        if c_end > cur {
            cur = c_end;
        }
        if cur >= end {
            break;
        }
    }
    if cur < end {
        out.push((cur, end));
    }
    out
}

fn insert_claimed(claimed: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    if start >= end {
        return;
    }
    let first = claimed.partition_point(|&(_, c_end)| c_end < start);
    let last = claimed.partition_point(|&(c_start, _)| c_start <= end);
    let mut new_start = start;
    let mut new_end = end;
    for &(c_start, c_end) in claimed.get(first..last).unwrap_or(&[]) {
        new_start = new_start.min(c_start);
        new_end = new_end.max(c_end);
    }
    claimed.splice(first..last, [(new_start, new_end)]);
}

fn collect_partition_table_ranges(
    reader: &BlockReader,
    source_len: u64,
    sector: u64,
    table_kind: TableKind,
    buckets: &mut Buckets,
) {
    // Always include MBR / protective MBR sector when present.
    if table_kind == TableKind::Mbr || table_kind == TableKind::Gpt {
        buckets.meta_core.push((0, 512.min(source_len), "mbr"));
    }

    if table_kind == TableKind::Gpt {
        for &sec in &[512u64, 4096u64] {
            if source_len < sec.saturating_mul(2) {
                continue;
            }
            // Primary GPT header & entries.
            let mut hdr = vec![0u8; sec as usize];
            if reader.read_shared(sec, &mut hdr).is_ok() && hdr.get(..8) == Some(b"EFI PART") {
                buckets.meta_core.push((0, sec, "protective_mbr"));
                buckets.meta_core.push((sec, sec, "gpt_primary_header"));
                if let Some((e_off, e_len)) = gpt_entries_range(&hdr, sec, source_len) {
                    buckets
                        .meta_core
                        .push((e_off, e_len, "gpt_primary_entries"));
                }
                if let Some(alt_lba) = hdr
                    .get(32..40)
                    .and_then(|s| s.try_into().ok())
                    .map(u64::from_le_bytes)
                    && let Some(alt_off) = alt_lba.checked_mul(sec)
                    && alt_off.saturating_add(sec) <= source_len
                {
                    buckets.meta_core.push((alt_off, sec, "gpt_backup_header"));
                    let mut bhdr = vec![0u8; sec as usize];
                    if reader.read_shared(alt_off, &mut bhdr).is_ok()
                        && bhdr.get(..8) == Some(b"EFI PART")
                        && let Some((be_off, be_len)) = gpt_entries_range(&bhdr, sec, source_len)
                    {
                        buckets
                            .meta_core
                            .push((be_off, be_len, "gpt_backup_entries"));
                    }
                }
                break;
            }
            // Primary damaged: still prioritize standard primary LBA 0..34 and tail backup.
            if sec == sector {
                buckets
                    .meta_core
                    .push((0, (34 * sec).min(source_len), "gpt_primary_fallback"));
            }
            let last_off = (source_len / sec).saturating_sub(1).saturating_mul(sec);
            let mut bhdr = vec![0u8; sec as usize];
            if reader.read_shared(last_off, &mut bhdr).is_ok() && bhdr.get(..8) == Some(b"EFI PART")
            {
                buckets.meta_core.push((last_off, sec, "gpt_backup_header"));
                if let Some((be_off, be_len)) = gpt_entries_range(&bhdr, sec, source_len) {
                    buckets
                        .meta_core
                        .push((be_off, be_len, "gpt_backup_entries"));
                }
                break;
            }
        }
    } else if table_kind == TableKind::Mbr {
        // Walk extended boot records (EBRs) so logical partition metadata is rescued early.
        let mut mbr = [0u8; 512];
        if reader.read_shared(0, &mut mbr).is_ok() && mbr.get(510..512) == Some(&[0x55, 0xaa]) {
            for i in 0..4usize {
                let Some(e) = mbr.get(446 + i * 16..446 + (i + 1) * 16) else {
                    continue;
                };
                if matches!(e[4], 0x05 | 0x0f | 0x85) {
                    let first = u64::from(u32::from_le_bytes([e[8], e[9], e[10], e[11]]));
                    let count = u64::from(u32::from_le_bytes([e[12], e[13], e[14], e[15]]));
                    let end = first.saturating_add(count);
                    let mut at = first;
                    let mut seen = HashSet::new();
                    while seen.len() < 128 && seen.insert(at) {
                        let Some(off) = at.checked_mul(sector) else {
                            break;
                        };
                        if off.saturating_add(512) > source_len {
                            break;
                        }
                        buckets.meta_core.push((off, 512, "mbr_ebr"));
                        let mut ebr = [0u8; 512];
                        if reader.read_shared(off, &mut ebr).is_err()
                            || ebr.get(510..512) != Some(&[0x55, 0xaa])
                        {
                            break;
                        }
                        let link = &ebr[462..478];
                        if !matches!(link[4], 0x05 | 0x0f | 0x85) {
                            break;
                        }
                        let rel =
                            u64::from(u32::from_le_bytes([link[8], link[9], link[10], link[11]]));
                        let next = first.saturating_add(rel);
                        if next >= end || rel == 0 {
                            break;
                        }
                        at = next;
                    }
                }
            }
        }
    }
}

fn gpt_entries_range(hdr: &[u8], sec: u64, source_len: u64) -> Option<(u64, u64)> {
    let entries_lba = u64::from_le_bytes(*hdr.get(72..)?.first_chunk()?);
    let count = u64::from(u32::from_le_bytes(*hdr.get(80..)?.first_chunk()?));
    let entry_size = u64::from(u32::from_le_bytes(*hdr.get(84..)?.first_chunk()?));
    if count == 0 || entry_size == 0 || entry_size > 4096 {
        return None;
    }
    let table_bytes = count.checked_mul(entry_size)?;
    if table_bytes > MAX_GPT_TABLE_BYTES {
        return None;
    }
    let off = entries_lba.checked_mul(sec)?;
    if off >= source_len {
        return None;
    }
    Some((off, table_bytes.min(source_len - off)))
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
    FsKind::Unknown
}

// ---------------------------------------------------------------------------
// Ext2 / Ext3 / Ext4
// ---------------------------------------------------------------------------

struct ExtMetaCtx {
    fs: ExtSuperblock,
    gdt: Vec<u8>,
}

impl ExtMetaCtx {
    fn open(
        media: &mut SliceReader<'_>,
        region_len: u64,
        warnings: &mut Vec<String>,
    ) -> Option<Self> {
        let mut sb_buf = [0u8; ext_l::SUPER_SIZE];
        let parsed = if media.read_exact(ext_l::SUPER_OFFSET, &mut sb_buf).is_ok() {
            ExtSuperblock::parse(&sb_buf, region_len).ok()
        } else {
            None
        };
        let fs = match parsed {
            Some(s) => s,
            None => {
                // Probe backup superblocks (groups 1, 3, 5, ...).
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
                            warnings.push(format!(
                                "PRIORITY_EXT_BACKUP_SUPERBLOCK used backup superblock in group {group}"
                            ));
                            found = Some(cand);
                            break 'probe;
                        }
                    }
                }
                found?
            }
        };
        let bs = u64::from(fs.block_size);
        let gdt_blk = u64::from(fs.first_data_block).saturating_add(1);
        let gdt_bytes = fs.groups.checked_mul(u64::from(fs.descriptor_size))?;
        if gdt_bytes > 64 * 1024 * 1024 {
            return None;
        }
        let gdt_off = gdt_blk.checked_mul(bs)?;
        let gdt = media.read_vec(gdt_off, gdt_bytes as usize).ok()?;
        Some(Self { fs, gdt })
    }

    fn group_desc(&self, g: u64) -> Option<(u64, u64, u64, u16)> {
        let ds = usize::from(self.fs.descriptor_size);
        let start = usize::try_from(g).ok()?.checked_mul(ds)?;
        let gd = self.gdt.get(start..start.checked_add(ds)?)?;
        let decode = |at: usize| -> u64 {
            let lo = u64::from(le32(gd, at).unwrap_or(0));
            let hi = if gd.len() >= 64 {
                u64::from(le32(gd, at + ext_l::BG_HIGH_DELTA).unwrap_or(0))
            } else {
                0
            };
            (hi << 32) | lo
        };
        Some((
            decode(ext_l::BG_BLOCK_BITMAP),
            decode(ext_l::BG_INODE_BITMAP),
            decode(ext_l::BG_INODE_TABLE),
            le16(gd, ext_l::BG_FLAGS).unwrap_or(0),
        ))
    }

    fn read_inode(&self, media: &mut SliceReader<'_>, ino: u32) -> Option<Vec<u8>> {
        if ino == 0 || ino > self.fs.inodes {
            return None;
        }
        let idx = u64::from(ino - 1);
        let ipg = u64::from(self.fs.inodes_per_group);
        if ipg == 0 {
            return None;
        }
        let g = idx / ipg;
        let rel = idx % ipg;
        let (_, _, itable, _) = self.group_desc(g)?;
        let bs = u64::from(self.fs.block_size);
        let off = itable
            .checked_mul(bs)?
            .checked_add(rel.checked_mul(u64::from(self.fs.inode_size))?)?;
        media.read_vec(off, usize::from(self.fs.inode_size)).ok()
    }

    /// Resolve physical block runs `(physical_block, len_blocks)` and metadata tree blocks
    /// `(map_block)` for an Ext2/3/4 inode without failing on unreadable sibling blocks.
    fn resolve_inode_blocks(
        &self,
        media: &mut SliceReader<'_>,
        inode: &[u8],
        size: u64,
        flags: u32,
    ) -> (Vec<(u64, u64)>, Vec<u64>) {
        let mut data_runs = Vec::new();
        let mut map_blocks = Vec::new();
        let mut seen = HashSet::new();
        let Ok(root) = field::<60>(inode, ext_l::I_BLOCK) else {
            return (data_runs, map_blocks);
        };
        let bs = u64::from(self.fs.block_size);
        let max_blocks = size.div_ceil(bs);
        if flags & 0x80000 != 0 {
            self.walk_extent_node(
                media,
                &root,
                0,
                true,
                &mut seen,
                &mut data_runs,
                &mut map_blocks,
            );
        } else {
            let ptrs: Vec<u32> = root
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect();
            for (slot, &ptr) in ptrs.iter().enumerate() {
                if ptr == 0 {
                    continue;
                }
                if slot < 12 {
                    let b = u64::from(ptr);
                    if b < self.fs.block_count {
                        data_runs.push((b, 1));
                    }
                } else {
                    let depth = (slot - 11) as u32;
                    self.walk_indirect(
                        media,
                        ptr,
                        depth,
                        max_blocks,
                        &mut seen,
                        &mut data_runs,
                        &mut map_blocks,
                    );
                }
            }
        }
        (data_runs, map_blocks)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_extent_node(
        &self,
        media: &mut SliceReader<'_>,
        node: &[u8],
        expected_depth: u16,
        is_root: bool,
        seen: &mut HashSet<u64>,
        data_runs: &mut Vec<(u64, u64)>,
        map_blocks: &mut Vec<u64>,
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
        let bs = u64::from(self.fs.block_size);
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
                let (len, unwritten) = if raw_len > 32_768 {
                    (u64::from(raw_len - 32_768), true)
                } else {
                    (u64::from(raw_len), false)
                };
                let phys = (u64::from(hi) << 32) | u64::from(lo);
                if unwritten || len == 0 || phys == 0 {
                    continue;
                }
                if phys.saturating_add(len) <= self.fs.block_count {
                    data_runs.push((phys, len));
                }
            } else {
                let (Ok(lo), Ok(hi)) = (le32(e, ext_l::EI_LO), le16(e, ext_l::EI_HI)) else {
                    continue;
                };
                let child_blk = (u64::from(hi) << 32) | u64::from(lo);
                if child_blk == 0 || child_blk >= self.fs.block_count || !seen.insert(child_blk) {
                    continue;
                }
                map_blocks.push(child_blk);
                if let Some(off) = child_blk.checked_mul(bs)
                    && let Ok(child) = media.read_vec(off, self.fs.block_size as usize)
                {
                    self.walk_extent_node(
                        media,
                        &child,
                        depth - 1,
                        false,
                        seen,
                        data_runs,
                        map_blocks,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_indirect(
        &self,
        media: &mut SliceReader<'_>,
        ptr: u32,
        depth: u32,
        max_blocks: u64,
        seen: &mut HashSet<u64>,
        data_runs: &mut Vec<(u64, u64)>,
        map_blocks: &mut Vec<u64>,
    ) {
        if ptr == 0 || depth == 0 || data_runs.len() as u64 >= max_blocks.max(1024) {
            return;
        }
        let blk = u64::from(ptr);
        if blk >= self.fs.block_count || !seen.insert(blk) {
            return;
        }
        map_blocks.push(blk);
        let bs = u64::from(self.fs.block_size);
        let Some(off) = blk.checked_mul(bs) else {
            return;
        };
        let Ok(buf) = media.read_vec(off, self.fs.block_size as usize) else {
            return;
        };
        for chunk in buf.as_chunks::<4>().0 {
            let child = u32::from_le_bytes(*chunk);
            if child == 0 {
                continue;
            }
            if depth == 1 {
                let b = u64::from(child);
                if b < self.fs.block_count {
                    data_runs.push((b, 1));
                }
            } else {
                self.walk_indirect(
                    media,
                    child,
                    depth - 1,
                    max_blocks,
                    seen,
                    data_runs,
                    map_blocks,
                );
            }
        }
    }
}

fn ext_priority(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    only: &[String],
    want_files: bool,
    buckets: &mut Buckets,
) {
    // Always preserve boot block + primary superblock region even if parsing fails.
    buckets
        .meta_core
        .push((base, region_len.min(4096), "ext_superblock"));

    let Some(ctx) = ExtMetaCtx::open(media, region_len, &mut buckets.warnings) else {
        buckets
            .warnings
            .push("PRIORITY_EXT_HEADER_UNREADABLE could not parse Ext superblock/BGDT".into());
        return;
    };
    let bs = u64::from(ctx.fs.block_size);
    let bpg = u64::from(ctx.fs.blocks_per_group);
    let header_blocks = u64::from(ctx.fs.first_data_block).saturating_add(1);
    buckets.meta_core.push((
        base,
        header_blocks.saturating_mul(bs).min(region_len),
        "ext_header",
    ));
    let gdt_blk = header_blocks;
    let gdt_bytes = ctx
        .fs
        .groups
        .saturating_mul(u64::from(ctx.fs.descriptor_size));
    let gdt_blocks = gdt_bytes.div_ceil(bs);
    buckets.meta_core.push((
        base.saturating_add(gdt_blk.saturating_mul(bs)),
        gdt_blocks.saturating_mul(bs),
        "ext_bgdt",
    ));

    let itable_blocks = (u64::from(ctx.fs.inodes_per_group)
        .saturating_mul(u64::from(ctx.fs.inode_size)))
    .div_ceil(bs);
    let mut backups_added = 0usize;
    for g in 0..ctx.fs.groups {
        let Some((bmap, imap, itable, flags)) = ctx.group_desc(g) else {
            continue;
        };
        if bmap > 0 && bmap < ctx.fs.block_count {
            buckets.meta_core.push((
                base.saturating_add(bmap.saturating_mul(bs)),
                bs,
                "ext_block_bitmap",
            ));
        }
        if imap > 0 && imap < ctx.fs.block_count {
            buckets.meta_core.push((
                base.saturating_add(imap.saturating_mul(bs)),
                bs,
                "ext_inode_bitmap",
            ));
        }
        if flags & 0x0001 == 0
            && itable > 0
            && itable.saturating_add(itable_blocks) <= ctx.fs.block_count
        {
            buckets.meta_core.push((
                base.saturating_add(itable.saturating_mul(bs)),
                itable_blocks.saturating_mul(bs),
                "ext_inode_table",
            ));
        }
        if backups_added < MAX_EXT_BACKUP_GROUPS && g > 0 && ctx.fs.has_backup(g) {
            let group_first =
                u64::from(ctx.fs.first_data_block).saturating_add(g.saturating_mul(bpg));
            let meta_blks = 1u64
                .saturating_add(gdt_blocks)
                .saturating_add(u64::from(ctx.fs.reserved_gdt));
            buckets.meta_core.push((
                base.saturating_add(group_first.saturating_mul(bs)),
                meta_blks.saturating_mul(bs),
                "ext_backup_super",
            ));
            backups_added += 1;
        }
    }

    // Journal inode (inode 8) goes into meta_journal so --only files are never starved on tiny budgets.
    if ctx.fs.compat & 0x04 != 0
        && !ctx.fs.external_journal
        && let Some(jino) = ctx.read_inode(media, 8)
    {
        let jsize = (u64::from(le32(&jino, ext_l::I_SIZE_HI).unwrap_or(0)) << 32)
            | u64::from(le32(&jino, ext_l::I_SIZE_LO).unwrap_or(0));
        let jflags = le32(&jino, ext_l::I_FLAGS).unwrap_or(0);
        let (jruns, jmaps) = ctx.resolve_inode_blocks(media, &jino, jsize, jflags);
        for blk in jmaps {
            buckets.meta_journal.push((
                base.saturating_add(blk.saturating_mul(bs)),
                bs,
                "ext_journal_map",
            ));
        }
        for (phys, len) in jruns {
            buckets.meta_journal.push((
                base.saturating_add(phys.saturating_mul(bs)),
                len.saturating_mul(bs),
                "ext_journal",
            ));
        }
    }

    if !want_files {
        return;
    }

    // Walk live directory tree to collect exact file extents and ancestor directory blocks.
    let typed = ctx.fs.incompat & 2 != 0;
    let mut visited_dirs = HashSet::new();
    let mut dir_ranges: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
    let mut queue: VecDeque<(u32, String, Vec<u32>, usize)> =
        VecDeque::from([(2u32, "/".to_owned(), Vec::new(), 0)]);
    let mut dirs_seen = 0usize;

    let mut matched_any = false;
    while let Some((ino, path, ancestors, depth)) = queue.pop_front() {
        if depth > MAX_DEPTH || dirs_seen >= MAX_DIRS {
            buckets
                .warnings
                .push("PRIORITY_EXT_WALK_LIMITED directory walk hit safety bound".into());
            break;
        }
        let Some(raw) = ctx.read_inode(media, ino) else {
            continue;
        };
        let Ok(mode) = le16(&raw, ext_l::I_MODE) else {
            continue;
        };
        let kind = mode & 0xf000;
        let is_dir = kind == 0x4000;
        let is_file = kind == 0x8000;
        if !is_dir && !is_file {
            continue;
        }
        let flags = le32(&raw, ext_l::I_FLAGS).unwrap_or(0);
        if flags & (0x1000_0000 | 0x800 | 4) != 0 {
            continue;
        }
        let size = (u64::from(le32(&raw, ext_l::I_SIZE_HI).unwrap_or(0)) << 32)
            | u64::from(le32(&raw, ext_l::I_SIZE_LO).unwrap_or(0));
        let (runs, maps) = ctx.resolve_inode_blocks(media, &raw, size, flags);

        if is_dir {
            if !visited_dirs.insert(ino) {
                continue;
            }
            dirs_seen += 1;
            let mut my_ranges = Vec::new();
            for blk in &maps {
                my_ranges.push((base.saturating_add(blk.saturating_mul(bs)), bs));
            }
            for &(phys, len) in &runs {
                my_ranges.push((
                    base.saturating_add(phys.saturating_mul(bs)),
                    len.saturating_mul(bs),
                ));
            }
            dir_ranges.insert(ino, my_ranges);

            let max_blocks = size / bs;
            let prefix = path.trim_end_matches('/');
            let mut next_ancestors = ancestors.clone();
            next_ancestors.push(ino);
            for (phys, len) in runs {
                for i in 0..len.min(max_blocks) {
                    let blk = phys.saturating_add(i);
                    let Some(off) = blk.checked_mul(bs) else {
                        break;
                    };
                    let Ok(bytes) = media.read_vec(off, ctx.fs.block_size as usize) else {
                        continue;
                    };
                    if let Ok(entries) =
                        ext_dirent::typed_entries(&bytes, ctx.fs.block_size, typed, ctx.fs.inodes)
                    {
                        for (child, name, _) in entries {
                            if name == "." || name == ".." {
                                continue;
                            }
                            let child_path = format!("{prefix}/{name}");
                            queue.push_back((child, child_path, next_ancestors.clone(), depth + 1));
                        }
                    }
                }
            }
        } else if path_matches(only, &path, false) {
            matched_any = true;
            buckets.matched_files.push(path);
            for anc in ancestors {
                if let Some(ar) = dir_ranges.get(&anc) {
                    for &(off, len) in ar {
                        buckets.files.push((off, len, "file_ancestor_dir"));
                    }
                }
            }
            for blk in maps {
                buckets.files.push((
                    base.saturating_add(blk.saturating_mul(bs)),
                    bs,
                    "file_map_block",
                ));
            }
            for (phys, len) in runs {
                buckets.files.push((
                    base.saturating_add(phys.saturating_mul(bs)),
                    len.saturating_mul(bs),
                    "file_data",
                ));
            }
        }
    }

    // Also include remaining directory blocks (bounded) right after matched file extents so
    // non-exact basename/glob `necrofs dump --only` walks never abort on zeroed sibling dirs
    // such as `/lost+found` in a partially rescued image.
    if matched_any {
        let mut added = 0usize;
        for dr in dir_ranges.into_values() {
            for (off, len) in dr {
                if added >= MAX_EXT_EXTRA_DIR_BLOCKS {
                    return;
                }
                buckets.meta_dirs.push((off, len, "ext_dir_block"));
                added = added.saturating_add(1);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FAT12 / FAT16 / FAT32 / exFAT
// ---------------------------------------------------------------------------

fn fat_priority(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    only: &[String],
    want_files: bool,
    buckets: &mut Buckets,
) {
    buckets
        .meta_core
        .push((base, region_len.min(4096), "fat_boot"));
    let g = match fs_fat::boot::open(media, &mut buckets.warnings) {
        Ok(g) => g,
        Err(e) => {
            buckets
                .warnings
                .push(format!("PRIORITY_FAT_BOOT_UNREADABLE {e}"));
            return;
        }
    };
    buckets
        .meta_core
        .push((base, g.heap_offset.min(region_len), "fat_tables"));

    let table = match fs_fat::table::Table::read(media, &g) {
        Ok(t) => t,
        Err(e) => {
            buckets
                .warnings
                .push(format!("PRIORITY_FAT_TABLE_UNREADABLE {e}"));
            return;
        }
    };

    let cb = u64::from(g.cluster_bytes);
    let push_runs = |dst: &mut Vec<(u64, u64, &'static str)>, runs: &[(u32, u32)], label| {
        for &(first, count) in runs {
            if let Some(off) = g.cluster_offset(first) {
                dst.push((
                    base.saturating_add(off),
                    u64::from(count).saturating_mul(cb),
                    label,
                ));
            }
        }
    };

    let (upcase, bitmap) = if g.kind == fs_fat::Kind::Exfat {
        let root_chain = table.chain(&g, g.root_cluster, u64::from(g.clusters).max(1));
        push_runs(&mut buckets.meta_core, &root_chain.runs, "exfat_root_dir");
        match fs_fat::content::exfat_tables(media, &g, &table, &mut buckets.warnings) {
            Ok((u, b)) => (u, b),
            Err(e) => {
                buckets
                    .warnings
                    .push(format!("PRIORITY_EXFAT_TABLES_UNREADABLE {e}"));
                (fs_fat::exfat::Upcase::ascii(), None)
            }
        }
    } else {
        if g.kind == fs_fat::Kind::Fat32 && g.valid(g.root_cluster) {
            let root_chain = table.chain(&g, g.root_cluster, u64::from(g.clusters).max(1));
            push_runs(&mut buckets.meta_core, &root_chain.runs, "fat32_root_dir");
        }
        (fs_fat::exfat::Upcase::ascii(), None)
    };

    if !want_files {
        return;
    }

    let used = |c: u32| match &bitmap {
        Some(b) => b.used(c),
        None => table.used(c),
    };
    let Ok(tree) = fs_fat::walk::walk(media, &g, &table, &upcase, &used, &mut |_| Ok(())) else {
        buckets
            .warnings
            .push("PRIORITY_FAT_WALK_FAILED could not walk directories for --only".into());
        return;
    };

    if g.kind == fs_fat::Kind::Exfat {
        for stream in tree.bitmaps.iter().chain(tree.upcase.iter()) {
            let needed = stream.length.div_ceil(cb).max(1);
            let c = table.chain(&g, stream.first_cluster, needed);
            if c.stop == fs_fat::table::Stop::End && c.clusters == needed {
                push_runs(&mut buckets.meta_core, &c.runs, "exfat_system_stream");
            } else {
                push_runs(
                    &mut buckets.meta_core,
                    &[(stream.first_cluster, u32::try_from(needed).unwrap_or(0))],
                    "exfat_system_stream",
                );
            }
        }
    }

    let mut any_match = false;
    for node in &tree.live {
        if node.directory || !path_matches(only, &node.path, true) {
            continue;
        }
        any_match = true;
        buckets.matched_files.push(node.path.clone());
        if node.first_cluster == 0 && node.size == 0 {
            continue;
        }
        if g.kind == fs_fat::Kind::Exfat && node.no_fat_chain {
            let count = node.size.div_ceil(cb).max(1) as u32;
            push_runs(
                &mut buckets.files,
                &[(node.first_cluster, count)],
                "file_data",
            );
        } else {
            let limit = node.size.div_ceil(cb).max(1);
            let chain = table.chain(&g, node.first_cluster, limit);
            push_runs(&mut buckets.files, &chain.runs, "file_data");
        }
    }
    if any_match {
        push_runs(
            &mut buckets.files,
            &tree.directory_clusters,
            "file_ancestor_dir",
        );
    }
}

// ---------------------------------------------------------------------------
// NTFS
// ---------------------------------------------------------------------------

fn ntfs_priority(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    only: &[String],
    want_files: bool,
    buckets: &mut Buckets,
) {
    buckets
        .meta_core
        .push((base, region_len.min(4096), "ntfs_boot"));

    let progress = Progress::new(false);
    let vol = match fs_ntfs::Volume::open(media, &progress) {
        Ok(v) => v,
        Err(e) => {
            buckets
                .warnings
                .push(format!("PRIORITY_NTFS_OPEN_FAILED {e}"));
            // Fall back to raw boot sector fields so $MFT / $MFTMirr start are still prioritized.
            if let Ok(boot) = media.read_vec(0, 512)
                && let Some(geom) = ntfs_l::parse_boot_sector(&boot)
            {
                let cb = u64::from(geom.cluster_bytes);
                if let Some(mft_off) = geom.cluster_offset(geom.mft_lcn) {
                    buckets.meta_core.push((
                        base.saturating_add(mft_off),
                        cb.max(16 * u64::from(geom.mft_record_size)),
                        "ntfs_mft_hint",
                    ));
                }
                if let Some(mirr_off) = geom.cluster_offset(geom.mft_mirr_lcn) {
                    buckets.meta_core.push((
                        base.saturating_add(mirr_off),
                        cb.max(4 * u64::from(geom.mft_record_size)),
                        "ntfs_mft_mirr_hint",
                    ));
                }
            }
            return;
        }
    };

    let geom = &vol.geometry;
    let bps = u64::from(geom.bytes_per_sector);
    let cb = u64::from(geom.cluster_bytes);
    let rec_len = u64::from(geom.mft_record_size);
    let vol_bytes = geom.total_sectors.saturating_mul(bps);
    if vol_bytes.saturating_add(bps) <= region_len {
        buckets
            .meta_core
            .push((base.saturating_add(vol_bytes), bps, "ntfs_backup_boot"));
    }
    if region_len >= bps {
        buckets
            .meta_core
            .push((base.saturating_add(region_len - bps), bps, "ntfs_tail_boot"));
    }
    if let Some(mirr_off) = geom.cluster_offset(geom.mft_mirr_lcn) {
        buckets.meta_core.push((
            base.saturating_add(mirr_off),
            (4 * rec_len).max(cb),
            "ntfs_mft_mirr",
        ));
    }

    let push_ntfs_runs =
        |dst: &mut Vec<(u64, u64, &'static str)>, runs: &[fs_ntfs::runs::DataRun], label| {
            for r in runs {
                if let Some(lcn) = r.lcn
                    && let Some(off) = geom.cluster_offset(lcn)
                {
                    dst.push((base.saturating_add(off), r.length.saturating_mul(cb), label));
                }
            }
        };

    for (rec_id, label, is_journal) in [
        (ntfs_l::MFT_REC_MFT, "ntfs_mft", false),
        (ntfs_l::MFT_REC_BITMAP, "ntfs_bitmap", false),
        (ntfs_l::MFT_REC_LOG_FILE, "ntfs_logfile", true),
    ] {
        if let Some(rec) = vol.records.get(&rec_id)
            && let Some(stream) = rec.data_streams().into_iter().find(|s| s.name.is_empty())
            && stream.non_resident
        {
            if is_journal {
                push_ntfs_runs(&mut buckets.meta_journal, &stream.runs, label);
            } else {
                push_ntfs_runs(&mut buckets.meta_core, &stream.runs, label);
            }
        }
    }

    if !want_files {
        return;
    }

    let mut matched_dirs = false;
    for plan in &vol.plans {
        if !plan.is_live || !path_matches(only, &plan.path, true) {
            continue;
        }
        matched_dirs = true;
        buckets.matched_files.push(plan.path.clone());
        if plan.non_resident {
            push_ntfs_runs(&mut buckets.files, &plan.runs, "file_data");
        }
    }
    if matched_dirs {
        for rec in vol.records.values() {
            if rec.is_directory() {
                let idx_runs = rec.index_alloc_runs("$I30");
                push_ntfs_runs(&mut buckets.files, &idx_runs, "file_ancestor_dir");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HFS+ / HFSX
// ---------------------------------------------------------------------------

fn hfs_priority(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    only: &[String],
    want_files: bool,
    buckets: &mut Buckets,
) {
    buckets
        .meta_core
        .push((base, region_len.min(4096), "hfs_header"));
    let vh = match hfs::open_volume_header(media, &mut buckets.warnings) {
        Ok(h) => h,
        Err(e) => {
            buckets
                .warnings
                .push(format!("PRIORITY_HFS_HEADER_UNREADABLE {e}"));
            return;
        }
    };
    if vh.volume_offset > 0 {
        buckets
            .meta_core
            .push((base, vh.volume_offset, "hfs_wrapper"));
    }
    let vol_abs = base.saturating_add(vh.volume_offset);
    buckets
        .meta_core
        .push((vol_abs, 2048u64.min(vh.volume_len), "hfs_vh"));
    if vh.volume_len >= 1024 {
        buckets.meta_core.push((
            vol_abs.saturating_add(vh.volume_len - 1024),
            1024,
            "hfs_alt_vh",
        ));
    }

    let bs = u64::from(vh.block_size);
    let push_extents = |dst: &mut Vec<(u64, u64, &'static str)>, ext: &[(u32, u32)], label| {
        for &(start, count) in ext {
            if count == 0 {
                continue;
            }
            if let Some(off) = vh.block_byte_offset(start) {
                dst.push((
                    base.saturating_add(off),
                    u64::from(count).saturating_mul(bs),
                    label,
                ));
            }
        }
    };

    let inline_alloc: Vec<(u32, u32)> = vh
        .allocation_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    push_extents(&mut buckets.meta_core, &inline_alloc, "hfs_allocation_file");
    let inline_ext: Vec<(u32, u32)> = vh
        .extents_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    push_extents(&mut buckets.meta_core, &inline_ext, "hfs_extents_file");

    let ext_map =
        hfs_catalog::read_extents_tree(media, &vh, &mut buckets.warnings).unwrap_or_default();
    let (alloc_extents, _) = ext_map.resolve(
        hfs_l::CNID_ALLOCATION_FILE,
        hfs_l::FORK_TYPE_DATA,
        &vh.allocation_file,
    );
    push_extents(
        &mut buckets.meta_core,
        &alloc_extents,
        "hfs_allocation_file",
    );
    let (cat_extents, _) = ext_map.resolve(
        hfs_l::CNID_CATALOG_FILE,
        hfs_l::FORK_TYPE_DATA,
        &vh.catalog_file,
    );
    push_extents(&mut buckets.meta_core, &cat_extents, "hfs_catalog_file");

    if !want_files {
        return;
    }

    let Ok((catalog, _)) =
        hfs_catalog::read_catalog_tree(media, &vh, &ext_map, &mut buckets.warnings)
    else {
        buckets
            .warnings
            .push("PRIORITY_HFS_CATALOG_UNREADABLE could not read catalog for --only".into());
        return;
    };

    let priv_dir_id = catalog
        .folders
        .values()
        .find(|f| f.parent_id == hfs_l::CNID_ROOT_FOLDER && f.name == hfs_l::PRIVATE_DATA_DIR)
        .map(|f| f.folder_id);
    let mut private_inodes = HashMap::new();
    for f in &catalog.files {
        if Some(f.parent_id) == priv_dir_id
            && let Some(num) = f
                .name
                .strip_prefix("iNode")
                .and_then(|s| s.parse::<u32>().ok())
        {
            private_inodes.insert(num, f);
        }
    }

    let empty_folders = std::collections::BTreeMap::new();
    for f in &catalog.files {
        let parent = hfs_catalog::folder_path(f.parent_id, &catalog.folders, &empty_folders)
            .unwrap_or_else(|| "/".to_owned());
        let full_path = hfs_catalog::join_path(&parent, &f.name);
        if !path_matches(only, &full_path, !catalog.case_sensitive) {
            continue;
        }
        buckets.matched_files.push(full_path);
        let target = if f.is_hard_link() {
            private_inodes.get(&f.special).copied().unwrap_or(f)
        } else {
            f
        };
        if !target.data_fork.is_empty() {
            let (runs, _) =
                ext_map.resolve(target.file_id, hfs_l::FORK_TYPE_DATA, &target.data_fork);
            push_extents(&mut buckets.files, &runs, "file_data");
        }
        if !target.resource_fork.is_empty() {
            let (runs, _) = ext_map.resolve(
                target.file_id,
                hfs_l::FORK_TYPE_RESOURCE,
                &target.resource_fork,
            );
            push_extents(&mut buckets.files, &runs, "file_rsrc");
        }
    }
}

// ---------------------------------------------------------------------------
// XFS
// ---------------------------------------------------------------------------

fn xfs_priority(
    media: &mut SliceReader<'_>,
    base: u64,
    region_len: u64,
    only: &[String],
    want_files: bool,
    buckets: &mut Buckets,
) {
    buckets
        .meta_core
        .push((base, region_len.min(4096), "xfs_superblock"));
    let sb = match fs_xfs::Superblock::read_primary(media, &mut buckets.warnings) {
        Ok(s) => s,
        Err(e) => {
            buckets
                .warnings
                .push(format!("PRIORITY_XFS_SUPERBLOCK_UNREADABLE {e}"));
            return;
        }
    };
    let ag_hdr_len = u64::from(sb.sectsize).saturating_mul(4);
    for agno in 0..sb.agcount.min(MAX_XFS_AGS) {
        if let Some(off) = sb.ag_offset(agno) {
            buckets
                .meta_core
                .push((base.saturating_add(off), ag_hdr_len, "xfs_ag_header"));
        }
    }
    if sb.logstart != 0
        && sb.logblocks > 0
        && let Some(log_off) = sb.fsblock_to_byte(sb.logstart)
    {
        let log_len = u64::from(sb.logblocks).saturating_mul(u64::from(sb.blocksize));
        buckets
            .meta_journal
            .push((base.saturating_add(log_off), log_len, "xfs_journal"));
    }

    if !want_files {
        return;
    }
    let Ok(vol) = fs_xfs::Volume::open(media) else {
        buckets
            .warnings
            .push("PRIORITY_XFS_OPEN_FAILED could not walk XFS tree for --only".into());
        return;
    };
    let bs = u64::from(vol.sb.blocksize);
    let mut matched_paths = Vec::new();
    for node in &vol.live {
        if node.kind == "file" && path_matches(only, &node.path, false) {
            buckets.matched_files.push(node.path.clone());
            matched_paths.push(node.path.clone());
            for ext in &node.extents {
                if ext.unwritten {
                    continue;
                }
                if let Some(off) = vol.sb.fsblock_to_byte(ext.startblock) {
                    buckets.files.push((
                        base.saturating_add(off),
                        ext.blockcount.saturating_mul(bs),
                        "file_data",
                    ));
                }
            }
        }
    }
    if !matched_paths.is_empty() {
        for node in &vol.live {
            if node.kind == "directory"
                && matched_paths
                    .iter()
                    .any(|p| node.path == "/" || p.starts_with(&format!("{}/", node.path)))
            {
                for ext in &node.extents {
                    if ext.unwritten {
                        continue;
                    }
                    if let Some(off) = vol.sb.fsblock_to_byte(ext.startblock) {
                        buckets.files.push((
                            base.saturating_add(off),
                            ext.blockcount.saturating_mul(bs),
                            "file_ancestor_dir",
                        ));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_and_subtraction_keep_tiers_disjoint() {
        assert_eq!(align_outward(100, 200, 512, 4096), Some((0, 512)));
        assert_eq!(align_outward(512, 513, 512, 4096), Some((512, 1024)));
        assert_eq!(align_outward(5000, 10, 512, 4096), None);

        let mut claimed = Vec::new();
        insert_claimed(&mut claimed, 1024, 2048);
        insert_claimed(&mut claimed, 3072, 4096);
        assert_eq!(
            subtract_claimed(0, 5120, &claimed),
            vec![(0, 1024), (2048, 3072), (4096, 5120)]
        );
        insert_claimed(&mut claimed, 2048, 3072);
        assert_eq!(claimed, vec![(1024, 4096)]);
    }
}
