//! Selective zero-fill planner for FAT12, FAT16, FAT32, and exFAT volumes.
//!
//! Protects every cluster claimed by non-matched live or deleted files, directory clusters,
//! and exFAT system streams. Scrubs VFAT LFN entries alongside short entries using `0xE5` + zeros
//! (never writing `0x00` in the middle of a directory, which would truncate later entries), and
//! scrubs exFAT File+Stream+FileName entry sets with valid recomputed `SetChecksum` values.

use super::io::{Patch, PatchData, SkippedRange, WipePlan};
use super::path_matches;
use crate::error::Result;
use crate::fs_fat::{Kind, Volume, boot, dir, exfat, layout::*, table::Table, walk};
use crate::progress::Progress;
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// Read raw bytes of a single directory and locate every slot offset for each entry/set.
struct DirSlot {
    /// Full absolute path of the entry inside the volume.
    path: String,
    /// Byte offsets (in the region) of EVERY 32-byte slot belonging to this entry (LFN + short,
    /// or exFAT File + Stream + FileName entries).
    slots: Vec<u64>,
    /// True if all following directory entries up to the end of the directory are empty (`0x00`).
    at_tail: bool,
    is_exfat_set: bool,
    /// Original secondary count (exFAT only).
    exfat_secondary: u8,
}

fn collect_fat_dir_slots(
    reader: &mut BlockReader,
    g: &boot::Geometry,
    table: &Table,
    upcase: &exfat::Upcase,
    used: &dyn Fn(u32) -> bool,
) -> Result<(Vec<DirSlot>, HashSet<u32>)> {
    let mut result = Vec::new();
    let mut dir_clusters = HashSet::new();
    let mut visited = HashSet::new();
    let cap = if g.kind == Kind::Exfat {
        64u64 << 20
    } else {
        65_536 * 32
    };
    let cluster = u64::from(g.cluster_bytes).max(1);

    enum DirLoc {
        Fixed(u64, u64),
        Chain(u32, u64),
        Run(u32, u64),
    }

    let root = match g.kind {
        Kind::Fat12 | Kind::Fat16 => DirLoc::Fixed(g.root_offset, g.root_bytes),
        _ => {
            visited.insert(g.root_cluster);
            DirLoc::Chain(g.root_cluster, cap)
        }
    };
    let mut queue = VecDeque::from([(root, String::new(), false)]);

    while let Some((loc, parent_path, parent_deleted)) = queue.pop_front() {
        let (buf, pieces, runs) = match loc {
            DirLoc::Fixed(at, len) => {
                let mut b = vec![0u8; len as usize];
                if reader.read(at, &mut b).is_err() {
                    continue;
                }
                (b, vec![(0usize, at, len as usize)], Vec::new())
            }
            DirLoc::Chain(first, limit) => {
                let chain = table.chain(g, first, limit.div_ceil(cluster).max(1));
                let Ok((b, p, _)) = walk::read_clusters(reader, g, &chain.runs, limit) else {
                    continue;
                };
                (b, p, chain.runs)
            }
            DirLoc::Run(first, len) => {
                let count = len.div_ceil(cluster).max(1) as u32;
                let Ok((b, p, _)) =
                    walk::read_clusters(reader, g, &[(first, count)], len.max(cluster))
                else {
                    continue;
                };
                (b, p, vec![(first, count)])
            }
        };
        if !parent_deleted {
            for (start, count) in runs {
                for c in start..start.saturating_add(count) {
                    dir_clusters.insert(c);
                }
            }
        }
        let offset_of = |idx: usize| -> Option<u64> {
            pieces
                .iter()
                .find(|(s, _, l)| idx >= *s && idx < s + l)
                .and_then(|(s, at, _)| at.checked_add((idx - s) as u64))
        };

        // Precompute where the last non-zero entry ends so we know if a wiped slot is strictly at tail.
        let total_entries = buf.len() / DIR_ENTRY;
        let mut last_live_idx = 0usize;
        for i in 0..total_entries {
            if buf.get(i * DIR_ENTRY).copied().unwrap_or(0) == 0 {
                break;
            }
            last_live_idx = i;
        }

        if g.kind == Kind::Exfat {
            let mut i = 0usize;
            while i < total_entries {
                let e = &buf[i * DIR_ENTRY..(i + 1) * DIR_ENTRY];
                let kind = e[0];
                if kind == 0 {
                    break;
                }
                if kind & 0x7f == EX_FILE & 0x7f {
                    let secondary = usize::from(e[EX_SECONDARY_COUNT]);
                    if (2..=18).contains(&secondary) && i + secondary < total_entries {
                        let span = 1 + secondary;
                        let slice = &buf[i * DIR_ENTRY..(i + span) * DIR_ENTRY];
                        let listing =
                            exfat::parse(slice, &|off| offset_of(i * DIR_ENTRY + off), upcase);
                        if let Some(entry) = listing.entries.first() {
                            let slots: Vec<u64> = (0..span)
                                .filter_map(|k| offset_of((i + k) * DIR_ENTRY))
                                .collect();
                            let full_path = format!("{parent_path}/{}", entry.name);
                            let at_tail = i + span > last_live_idx;
                            result.push(DirSlot {
                                path: full_path.clone(),
                                slots,
                                at_tail,
                                is_exfat_set: true,
                                exfat_secondary: secondary as u8,
                            });
                            if entry.directory
                                && g.valid(entry.first_cluster)
                                && visited.insert(entry.first_cluster)
                            {
                                let is_del = parent_deleted || entry.deleted;
                                if !is_del || !used(entry.first_cluster) {
                                    let child_loc = if entry.no_fat_chain {
                                        DirLoc::Run(entry.first_cluster, entry.size.min(cap))
                                    } else if is_del {
                                        DirLoc::Run(entry.first_cluster, cluster)
                                    } else {
                                        DirLoc::Chain(entry.first_cluster, cap)
                                    };
                                    queue.push_back((child_loc, full_path, is_del));
                                }
                            }
                            i += span;
                            continue;
                        }
                    }
                }
                i += 1;
            }
        } else {
            let listing = dir::parse(&buf, &offset_of);
            if parent_deleted && !listing.has_dots {
                continue;
            }
            // Track preceding LFN slot indices for each short entry.
            let mut lfn_indices: Vec<usize> = Vec::new();
            let mut short_to_slots: BTreeMap<u64, (Vec<u64>, bool)> = BTreeMap::new();
            for i in 0..total_entries {
                let e = &buf[i * DIR_ENTRY..(i + 1) * DIR_ENTRY];
                let first = e[0];
                if first == 0 {
                    break;
                }
                let attr = e[DIR_ATTR];
                if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
                    if e[LFN_TYPE] == 0 && e[LFN_CLUSTER] == 0 && e[LFN_CLUSTER + 1] == 0 {
                        lfn_indices.push(i);
                    } else {
                        lfn_indices.clear();
                    }
                    continue;
                }
                let my_lfns = std::mem::take(&mut lfn_indices);
                if let Some(short_off) = offset_of(i * DIR_ENTRY) {
                    let mut slots: Vec<u64> = my_lfns
                        .into_iter()
                        .filter_map(|k| offset_of(k * DIR_ENTRY))
                        .collect();
                    slots.push(short_off);
                    short_to_slots.insert(short_off, (slots, i >= last_live_idx));
                }
            }
            for entry in listing.entries {
                let Some(short_off) = entry.at else {
                    continue;
                };
                let (slots, at_tail) = short_to_slots
                    .remove(&short_off)
                    .unwrap_or_else(|| (vec![short_off], false));
                let full_path = format!("{parent_path}/{}", entry.name);
                result.push(DirSlot {
                    path: full_path.clone(),
                    slots,
                    at_tail,
                    is_exfat_set: false,
                    exfat_secondary: 0,
                });
                let first = if g.kind == Kind::Fat32 {
                    entry.first_cluster
                } else {
                    entry.first_cluster & 0xffff
                };
                if entry.directory && g.valid(first) && visited.insert(first) {
                    let is_del = parent_deleted || entry.deleted;
                    if !is_del || !used(first) {
                        let child_loc = if is_del {
                            DirLoc::Run(first, cluster)
                        } else {
                            DirLoc::Chain(first, cap)
                        };
                        queue.push_back((child_loc, full_path, is_del));
                    }
                }
            }
        }
    }
    Ok((result, dir_clusters))
}

/// Update one cluster entry inside a FAT buffer (handles FAT12 bit-packing, FAT16, FAT32, exFAT).
fn write_fat_entry(kind: Kind, fat: &mut [u8], cluster: u32, value: u32) {
    let idx = cluster as usize;
    match kind {
        Kind::Fat12 => {
            let at = idx + idx / 2;
            if at + 2 <= fat.len() {
                let mut pair = u16::from_le_bytes([fat[at], fat[at + 1]]);
                let v = (value & 0xfff) as u16;
                pair = if cluster % 2 == 1 {
                    (pair & 0x000f) | (v << 4)
                } else {
                    (pair & 0xf000) | v
                };
                fat[at..at + 2].copy_from_slice(&pair.to_le_bytes());
            }
        }
        Kind::Fat16 => {
            let at = idx * 2;
            if at + 2 <= fat.len() {
                fat[at..at + 2].copy_from_slice(&(value as u16).to_le_bytes());
            }
        }
        Kind::Fat32 => {
            let at = idx * 4;
            if at + 4 <= fat.len() {
                let orig = u32::from_le_bytes([fat[at], fat[at + 1], fat[at + 2], fat[at + 3]]);
                let updated = (orig & 0xf000_0000) | (value & FAT32_MASK);
                fat[at..at + 4].copy_from_slice(&updated.to_le_bytes());
            }
        }
        Kind::Exfat => {
            let at = idx * 4;
            if at + 4 <= fat.len() {
                fat[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
    }
}

/// Build the selective wipe plan for a FAT12/16/32 or exFAT volume.
pub(crate) fn plan(
    reader: &mut BlockReader,
    patterns: &[String],
    clear_journal: bool,
    progress: &Progress,
) -> Result<WipePlan> {
    let volume = Volume::open(reader, progress)?;
    let g = &volume.geometry;
    let mut plan = WipePlan {
        filesystem: g.kind.name(),
        ..Default::default()
    };
    if clear_journal {
        plan.warnings.push(
            "NO_JOURNAL FAT and exFAT keep no journal; --clear-journal had no journal region to wipe."
                .into(),
        );
    }

    let (upcase, bitmap) = if g.kind == Kind::Exfat {
        let mut dummy = Vec::new();
        crate::fs_fat::content::exfat_tables(reader, g, &volume.table, &mut dummy)?
    } else {
        (exfat::Upcase::ascii(), None)
    };
    let used = |c: u32| match &bitmap {
        Some(b) => b.used(c),
        None => volume.table.used(c),
    };
    let (dir_slots, dir_clusters) =
        collect_fat_dir_slots(reader, g, &volume.table, &upcase, &used)?;

    let mut protected_clusters: HashSet<u32> = dir_clusters;
    // Also protect exFAT system clusters (bitmap/upcase) via the root directory entries.
    if g.kind == Kind::Exfat {
        let chain = volume.table.chain(g, g.root_cluster, 16);
        if let Ok((root_bytes, _, _)) = walk::read_clusters(reader, g, &chain.runs, 1 << 20) {
            let parsed = exfat::parse(&root_bytes, &|_| None, &upcase);
            for bm in parsed.bitmaps {
                let n = bm.length.div_ceil(u64::from(g.cluster_bytes)) as u32;
                for c in bm.first_cluster..bm.first_cluster.saturating_add(n) {
                    protected_clusters.insert(c);
                }
            }
            if let Some(up) = parsed.upcase {
                let n = up.length.div_ceil(u64::from(g.cluster_bytes)) as u32;
                for c in up.first_cluster..up.first_cluster.saturating_add(n) {
                    protected_clusters.insert(c);
                }
            }
        }
    }

    let mut target_clusters: BTreeSet<u32> = BTreeSet::new();
    let mut matched_live_clusters: HashSet<u32> = HashSet::new();
    let mut free_fat_clusters: BTreeSet<u32> = BTreeSet::new();
    let mut matched_paths_set: HashSet<String> = HashSet::new();

    for node in &volume.live {
        if node.directory {
            continue;
        }
        let is_match = path_matches(patterns, &node.path, true);
        let (runs, _, _) = volume.live_runs(node);
        if is_match {
            plan.matched_paths.push(node.path.clone());
            matched_paths_set.insert(node.path.to_ascii_lowercase());
            for (first, count) in runs {
                for c in first..first.saturating_add(count) {
                    if g.valid(c) {
                        target_clusters.insert(c);
                        matched_live_clusters.insert(c);
                        free_fat_clusters.insert(c);
                    }
                }
            }
        } else {
            for (first, count) in runs {
                for c in first..first.saturating_add(count) {
                    protected_clusters.insert(c);
                }
            }
        }
    }

    for p in &volume.plans {
        let is_match = path_matches(patterns, &p.node.path, true);
        if is_match {
            plan.matched_paths.push(p.node.path.clone());
            matched_paths_set.insert(p.node.path.to_ascii_lowercase());
            for r in &p.runs {
                if r.unwritten {
                    continue;
                }
                for c in r.physical..r.physical.saturating_add(r.length) {
                    if let Ok(c32) = u32::try_from(c)
                        && g.valid(c32)
                    {
                        target_clusters.insert(c32);
                    }
                }
            }
        } else {
            for r in &p.runs {
                if r.unwritten {
                    continue;
                }
                for c in r.physical..r.physical.saturating_add(r.length) {
                    if let Ok(c32) = u32::try_from(c) {
                        protected_clusters.insert(c32);
                    }
                }
            }
        }
    }

    // 1. Zero unshared data clusters.
    let csize = u64::from(g.cluster_bytes);
    let mut actually_freed = BTreeSet::new();
    for c in target_clusters {
        let Some(off) = g.cluster_offset(c) else {
            continue;
        };
        if protected_clusters.contains(&c) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: csize,
                reason: "shared_with_other_file_or_directory".into(),
            });
            continue;
        }
        if !matched_live_clusters.contains(&c) && volume.used(c) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: csize,
                reason: "cluster_in_use".into(),
            });
            continue;
        }
        plan.patches.push(Patch {
            offset: off,
            data: PatchData::Zeros(csize),
            kind: "data",
            detail: format!("{} data cluster {c}", g.kind.name()),
        });
        if free_fat_clusters.contains(&c) {
            actually_freed.insert(c);
        }
    }

    // Free unshared FAT entries of wiped live files across all mirrored FAT copies (or active exFAT copy).
    if !actually_freed.is_empty() {
        let copies: Vec<u8> = if g.mirrored {
            (0..g.fat_copies).collect()
        } else {
            vec![g.active_fat]
        };
        for copy in copies {
            let fat_start = g.fat_offset + u64::from(copy) * g.fat_bytes;
            let mut fat_buf = vec![0u8; g.fat_bytes as usize];
            if reader.read(fat_start, &mut fat_buf).is_ok() {
                for &c in &actually_freed {
                    write_fat_entry(g.kind, &mut fat_buf, c, 0);
                }
                plan.patches.push(Patch {
                    offset: fat_start,
                    data: PatchData::Bytes(fat_buf),
                    kind: "metadata",
                    detail: format!(
                        "{} FAT copy {copy} freed wiped live clusters",
                        g.kind.name()
                    ),
                });
            }
        }
    }

    // 2. Scrub directory entry slots (LFN + short for FAT, File + Stream + FileName for exFAT).
    for ds in dir_slots {
        if !matched_paths_set.contains(&ds.path.to_ascii_lowercase())
            && !path_matches(patterns, &ds.path, true)
        {
            continue;
        }
        if ds.at_tail {
            for &off in &ds.slots {
                plan.patches.push(Patch {
                    offset: off,
                    data: PatchData::Zeros(DIR_ENTRY as u64),
                    kind: "directory",
                    detail: format!("{} directory entry zeroed ({})", g.kind.name(), ds.path),
                });
            }
        } else if ds.is_exfat_set {
            // Keep non-zero InUse=0 markers (0x05/0x40/0x41) with all payload bytes zeroed and
            // recompute a valid exFAT SetChecksum (with InUse bits restored per §6.3.3).
            let span = ds.slots.len();
            let mut zeroed_set = vec![0u8; span * DIR_ENTRY];
            zeroed_set[0] = 0x05;
            zeroed_set[EX_SECONDARY_COUNT] = ds.exfat_secondary;
            if span >= 2 {
                zeroed_set[DIR_ENTRY] = 0x40;
            }
            for k in 2..span {
                zeroed_set[k * DIR_ENTRY] = 0x41;
            }
            let mut for_csum = zeroed_set.clone();
            for k in 0..span {
                for_csum[k * DIR_ENTRY] |= EX_IN_USE;
            }
            let csum = exfat::set_checksum(&for_csum);
            zeroed_set[EX_SET_CHECKSUM..EX_SET_CHECKSUM + 2].copy_from_slice(&csum.to_le_bytes());
            for (k, &off) in ds.slots.iter().enumerate() {
                plan.patches.push(Patch {
                    offset: off,
                    data: PatchData::Bytes(zeroed_set[k * DIR_ENTRY..(k + 1) * DIR_ENTRY].to_vec()),
                    kind: "directory",
                    detail: format!(
                        "exFAT unused entry slot {k} (SetChecksum={csum:#06x}, {})",
                        ds.path
                    ),
                });
            }
        } else {
            // FAT12/16/32: mark 0xE5 + 31 zero bytes so later directory entries stay reachable.
            let mut blank = vec![0u8; DIR_ENTRY];
            blank[0] = DIR_DELETED;
            for &off in &ds.slots {
                plan.patches.push(Patch {
                    offset: off,
                    data: PatchData::Bytes(blank.clone()),
                    kind: "directory",
                    detail: format!("{} directory entry wiped ({})", g.kind.name(), ds.path),
                });
            }
        }
    }

    Ok(plan)
}
