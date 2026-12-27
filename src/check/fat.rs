//! FAT12/16/32 and exFAT integrity checker and selective safe offline repair.
//!
//! Checks:
//! - FAT32 Primary vs Backup Boot Sector and `FSInfo` signatures/free count/next-free hint.
//! - exFAT Main vs Backup Boot Region (sectors 0..12 vs 12..24) and sector 11 checksums.
//! - FAT1 vs FAT2 comparison (mirrored FAT12/16/32).
//! - Dirty bit (`FAT[1]` clean shutdown bit on FAT16/32; `VolumeFlags & 2` on exFAT).
//! - VFAT LFN short-name checksums and exFAT `SetChecksum` + Up-case Table checksum.
//! - Cluster chain loops, out-of-range links, truncated chains, bad-cluster references,
//!   cross-linked clusters, and orphan allocated clusters/exFAT bitmap bits.
//!
//! Safe repairs:
//! - Restore damaged Primary↔Backup Boot Sector / Boot Region.
//! - Synchronize damaged FAT copy from intact copy (FAT1↔FAT2).
//! - Fix FAT32 `FSInfo` signatures, free count, and next-free hint (primary & backup).
//! - Recompute exFAT Main/Backup Boot checksums, `PercentInUse`, and live `SetChecksum`.
//! - Reclaim clean unreferenced orphan FAT entries / exFAT Allocation Bitmap bits.

use super::{CheckIssue, FsCheckOutcome, RepairPatch, le16, le32, le64};
use crate::fs_fat::{Kind, boot, exfat, layout::*};
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

const MAX_DIR_CLUSTERS: usize = 65_536;
const MAX_DIR_ENTRIES: usize = 500_000;
const FSINFO_FREE_COUNT: usize = 488;
const FSINFO_NEXT_FREE: usize = 492;
const FSINFO_TRAIL: usize = 508;
const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;

fn put_le16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_le32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn short_name_checksum(name11: &[u8]) -> u8 {
    name11
        .iter()
        .take(11)
        .fold(0u8, |s, &b| s.rotate_right(1).wrapping_add(b))
}

fn read_fat_entry(kind: Kind, raw: &[u8], idx: usize) -> u32 {
    match kind {
        Kind::Fat12 => {
            let at = idx + idx / 2;
            let pair = u32::from(le16(raw, at).unwrap_or(0));
            if idx % 2 == 1 {
                pair >> 4
            } else {
                pair & 0x0fff
            }
        }
        Kind::Fat16 => u32::from(le16(raw, idx * 2).unwrap_or(0)),
        Kind::Fat32 => le32(raw, idx * 4).unwrap_or(0) & FAT32_MASK,
        Kind::Exfat => le32(raw, idx * 4).unwrap_or(0),
    }
}

fn write_fat_entry(kind: Kind, raw: &mut [u8], idx: usize, val: u32) {
    match kind {
        Kind::Fat12 => {
            let at = idx + idx / 2;
            if at + 2 > raw.len() {
                return;
            }
            let cur = le16(raw, at).unwrap_or(0);
            let next = if idx % 2 == 1 {
                (cur & 0x000f) | (((val & 0x0fff) as u16) << 4)
            } else {
                (cur & 0xf000) | ((val & 0x0fff) as u16)
            };
            put_le16(raw, at, next);
        }
        Kind::Fat16 => {
            if idx * 2 + 2 <= raw.len() {
                put_le16(raw, idx * 2, val as u16);
            }
        }
        Kind::Fat32 => {
            if idx * 4 + 4 <= raw.len() {
                let top = le32(raw, idx * 4).unwrap_or(0) & !FAT32_MASK;
                put_le32(raw, idx * 4, top | (val & FAT32_MASK));
            }
        }
        Kind::Exfat => {
            if idx * 4 + 4 <= raw.len() {
                put_le32(raw, idx * 4, val);
            }
        }
    }
}

fn is_end(kind: Kind, val: u32) -> bool {
    match kind {
        Kind::Fat12 => val >= 0x0ff8,
        Kind::Fat16 => val >= 0xfff8,
        Kind::Fat32 => val >= 0x0fff_fff8,
        Kind::Exfat => val == u32::MAX,
    }
}

fn is_bad(kind: Kind, val: u32) -> bool {
    match kind {
        Kind::Fat12 => val == FAT12_BAD,
        Kind::Fat16 => val == FAT16_BAD,
        Kind::Fat32 => val == FAT32_BAD,
        Kind::Exfat => val == EXFAT_BAD,
    }
}

fn is_free(val: u32) -> bool {
    val == 0
}

fn exfat_region_ok(region: &[u8], sector: usize) -> bool {
    let sum = boot::exfat_checksum(region, sector);
    let start = sector.saturating_mul(11);
    region
        .get(start..start.saturating_add(sector))
        .is_some_and(|s| {
            !s.is_empty()
                && s.as_chunks::<4>()
                    .0
                    .iter()
                    .all(|c| u32::from_le_bytes(*c) == sum)
        })
}

fn seal_exfat_region(region: &mut [u8], sector: usize) {
    let sum = boot::exfat_checksum(region, sector);
    let start = sector.saturating_mul(11);
    if let Some(sec11) = region.get_mut(start..start.saturating_add(sector)) {
        for chunk in sec11.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&sum.to_le_bytes());
        }
    }
}

fn read_bytes(reader: &BlockReader, offset: u64, len: u64) -> Option<Vec<u8>> {
    if len > 256 * 1024 * 1024 {
        return None;
    }
    let end = offset.checked_add(len)?;
    if end > reader.length {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    reader.read_shared(offset, &mut buf).ok()?;
    Some(buf)
}

/// Entry point for checking FAT12, FAT16, FAT32, and exFAT volumes.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let head = read_bytes(reader, 0, reader.length.min(4096)).unwrap_or_default();
    if let Some(b) = boot::recognize(&head) {
        return if b.kind == Kind::Exfat {
            check_exfat(reader, Some(b.geometry))
        } else {
            check_fat(reader, b.geometry, head, false)
        };
    }
    // Primary boot sector damaged: probe FAT32 (sector 6) and exFAT (sector 12) backups.
    for shift in 9..=12u32 {
        let sec = 1u64 << shift;
        if let Some(reg) = read_bytes(reader, 12 * sec, 12 * sec)
            && let Some(b) = boot::recognize(&reg)
            && b.kind == Kind::Exfat
            && u64::from(b.geometry.bytes_per_sector) == sec
        {
            return check_exfat(reader, None);
        }
        if let Some(copy) = read_bytes(reader, 6 * sec, sec)
            && let Some(b) = boot::recognize(&copy)
            && b.kind == Kind::Fat32
            && u64::from(b.geometry.bytes_per_sector) == sec
        {
            let mut g = b.geometry;
            g.boot_source = "backup";
            return check_fat(reader, g, copy, true);
        }
    }
    FsCheckOutcome {
        filesystem: "fat".into(),
        repair_supported: false,
        issues: vec![CheckIssue::error(
            "FAT_BOOT_DAMAGED",
            false,
            "sector 0",
            "Neither primary nor backup FAT/exFAT boot sector is valid.",
        )],
        patches: Vec::new(),
        warnings: Vec::new(),
        partition_table: None,
    }
}

fn check_fat(
    reader: &BlockReader,
    g: boot::Geometry,
    primary_head: Vec<u8>,
    primary_restored: bool,
) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let mut patches = Vec::new();
    let warnings = Vec::new();
    let sector = u64::from(g.bytes_per_sector);
    let fs_label = g.kind.name().to_string();

    if primary_restored {
        issues.push(CheckIssue::error(
            "FAT_PRIMARY_BOOT_DAMAGED",
            true,
            "sector 0",
            "Primary FAT32 boot sector is damaged; restoring from backup boot sector 6.",
        ));
        let mut restored = primary_head.clone();
        restored.truncate(g.bytes_per_sector as usize);
        patches.push(RepairPatch {
            offset: 0,
            bytes: restored,
            code: "FAT_RESTORE_PRIMARY_BOOT".into(),
            location: "sector 0".into(),
            detail: "Restored primary FAT32 boot sector from backup boot sector 6.".into(),
        });
    } else if g.kind == Kind::Fat32 {
        let bkp_sec = u64::from(le16(&primary_head, BACKUP_BOOT).unwrap_or(0));
        if bkp_sec != 0 && bkp_sec != 0xffff {
            match read_bytes(reader, bkp_sec * sector, sector) {
                Some(copy)
                    if copy.len() >= 512
                        && copy[..90] == primary_head[..90]
                        && copy[510..512] == [0x55, 0xaa] => {}
                Some(_) => {
                    issues.push(CheckIssue::warn(
                        "FAT_BACKUP_BOOT_MISMATCH",
                        true,
                        format!("sector {bkp_sec}"),
                        format!("FAT32 backup boot sector {bkp_sec} differs from primary or lacks 0x55AA."),
                    ));
                    patches.push(RepairPatch {
                        offset: bkp_sec * sector,
                        bytes: primary_head[..g.bytes_per_sector as usize].to_vec(),
                        code: "FAT_SYNC_BACKUP_BOOT".into(),
                        location: format!("sector {bkp_sec}"),
                        detail: format!("Synchronized backup boot sector {bkp_sec} from primary."),
                    });
                }
                None => {}
            }
        }
    }

    // Read FAT copies.
    let mut raw_fats: Vec<Vec<u8>> = Vec::new();
    for copy_idx in 0..u64::from(g.fat_copies) {
        let off = g.fat_offset + copy_idx * g.fat_bytes;
        match read_bytes(reader, off, g.fat_bytes) {
            Some(buf) => raw_fats.push(buf),
            None => {
                issues.push(CheckIssue::error(
                    "FAT_UNREADABLE",
                    false,
                    format!("FAT copy {}", copy_idx + 1),
                    "FAT table lies past end of volume or could not be read.",
                ));
                return FsCheckOutcome {
                    filesystem: fs_label,
                    repair_supported: true,
                    issues,
                    patches: Vec::new(),
                    warnings,
                    partition_table: None,
                };
            }
        }
    }

    let entries = g.entries();
    let active = (g.active_fat as usize).min(raw_fats.len().saturating_sub(1));
    let mut working_fat = raw_fats[active].clone();
    let mut fat_copy_mismatch = false;

    if g.mirrored && raw_fats.len() >= 2 {
        let mut any_diff = false;
        for (idx, copy) in raw_fats.iter().enumerate() {
            if idx != active && copy != &raw_fats[active] {
                any_diff = true;
                break;
            }
        }
        if any_diff {
            fat_copy_mismatch = true;
            // Prefer FAT1 unless FAT1 entry 0 lacks valid media byte while FAT2 has it.
            let fat0_ok = read_fat_entry(g.kind, &raw_fats[0], 0) & 0xff >= 0xf0;
            let fat1_ok = read_fat_entry(g.kind, &raw_fats[1], 0) & 0xff >= 0xf0;
            let fat_sync_source = if !fat0_ok && fat1_ok {
                working_fat = raw_fats[1].clone();
                1
            } else {
                working_fat = raw_fats[0].clone();
                0
            };
            issues.push(CheckIssue::error(
                "FAT_COPIES_DIFFER",
                true,
                "FAT1 vs FAT2",
                format!(
                    "Mirrored FAT copies differ; copy {} selected as valid sync source.",
                    fat_sync_source + 1
                ),
            ));
        }
    }

    // Dirty bit check in FAT[1].
    let mut unsafe_state = false;
    let fat1_val = read_fat_entry(g.kind, &working_fat, 1);
    let dirty = match g.kind {
        Kind::Fat16 => fat1_val & 0x8000 == 0,
        Kind::Fat32 => fat1_val & 0x0800_0000 == 0,
        _ => false,
    };
    if dirty {
        unsafe_state = true;
        issues.push(CheckIssue::warn(
            "FAT_DIRTY_BIT",
            false,
            "FAT[1]",
            "Volume dirty shutdown bit is set in FAT[1]; run `necrofs dump` first and use native fsck.vfat/chkdsk.",
        ));
    }

    // Walk live directory tree and validate every FAT chain & LFN checksum.
    let mut owner: HashMap<u32, String> = HashMap::new();
    let mut dir_seen: BTreeSet<u32> = BTreeSet::new();
    let mut queue: VecDeque<(Option<u32>, String)> = VecDeque::new(); // None = FAT12/16 fixed root
    if g.kind == Kind::Fat32 {
        queue.push_back((Some(g.root_cluster), "/".into()));
    } else {
        queue.push_back((None, "/".into()));
    }

    let mut follow_chain = |first: u32,
                            label: &str,
                            expected_size: Option<u64>,
                            issues: &mut Vec<CheckIssue>,
                            unsafe_state: &mut bool|
     -> Vec<u32> {
        let mut chain = Vec::new();
        if !g.valid(first) {
            *unsafe_state = true;
            issues.push(CheckIssue::error(
                "FAT_CHAIN_OUT_OF_RANGE",
                false,
                label.to_string(),
                format!("{label} starts at invalid cluster {first}."),
            ));
            return chain;
        }
        let mut visited_local = BTreeSet::new();
        let mut cur = first;
        loop {
            if !visited_local.insert(cur) {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "FAT_CHAIN_CYCLE",
                    false,
                    label.to_string(),
                    format!("Cluster chain for {label} loops back to cluster {cur}."),
                ));
                break;
            }
            if let Some(prev) = owner.get(&cur)
                && prev != label
            {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "FAT_CROSSLINKED_CLUSTER",
                    false,
                    format!("cluster {cur}"),
                    format!("Cluster {cur} is cross-linked between '{prev}' and '{label}'."),
                ));
            } else {
                owner.entry(cur).or_insert_with(|| label.to_string());
            }
            chain.push(cur);
            if chain.len() > entries {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "FAT_CHAIN_CYCLE",
                    false,
                    label.to_string(),
                    format!("Cluster chain for {label} exceeded total cluster count."),
                ));
                break;
            }
            let next = read_fat_entry(g.kind, &working_fat, cur as usize);
            if is_end(g.kind, next) {
                break;
            } else if is_free(next) {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "FAT_CHAIN_TRUNCATED",
                    false,
                    label.to_string(),
                    format!("Cluster chain for {label} terminates at FREE entry (cluster {cur})."),
                ));
                break;
            } else if is_bad(g.kind, next) {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "FAT_CHAIN_BAD_CLUSTER",
                    false,
                    label.to_string(),
                    format!("Cluster chain for {label} links to BAD cluster {cur}."),
                ));
                break;
            } else if !g.valid(next) {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "FAT_CHAIN_OUT_OF_RANGE",
                    false,
                    label.to_string(),
                    format!("Cluster chain for {label} links to out-of-range cluster {next}."),
                ));
                break;
            }
            cur = next;
        }
        if let Some(size) = expected_size {
            let cap = (chain.len() as u64).saturating_mul(u64::from(g.cluster_bytes));
            if size > cap {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "FAT_SIZE_EXCEEDS_CHAIN",
                    false,
                    label.to_string(),
                    format!(
                        "{label} size {size} bytes exceeds allocated chain capacity {cap} bytes."
                    ),
                ));
            }
        }
        chain
    };

    let mut entry_count = 0usize;
    while let Some((dir_cluster_opt, dir_path)) = queue.pop_front() {
        let raw_dir = match dir_cluster_opt {
            None => read_bytes(reader, g.root_offset, g.root_bytes).unwrap_or_default(),
            Some(c) => {
                if !dir_seen.insert(c) || dir_seen.len() > MAX_DIR_CLUSTERS {
                    continue;
                }
                let chain = follow_chain(c, &dir_path, None, &mut issues, &mut unsafe_state);
                let mut buf = Vec::with_capacity(chain.len() * g.cluster_bytes as usize);
                for cl in chain {
                    if let Some(off) = g.cluster_offset(cl)
                        && let Some(data) = read_bytes(reader, off, u64::from(g.cluster_bytes))
                    {
                        buf.extend_from_slice(&data);
                    }
                }
                buf
            }
        };

        let mut pending_lfn_csums: Vec<u8> = Vec::new();
        for slot in raw_dir.as_chunks::<DIR_ENTRY>().0 {
            entry_count += 1;
            if entry_count > MAX_DIR_ENTRIES {
                unsafe_state = true;
                break;
            }
            let first = slot[DIR_NAME];
            if first == 0x00 {
                break;
            }
            if first == DIR_DELETED {
                pending_lfn_csums.clear();
                continue;
            }
            let attr = slot[DIR_ATTR];
            if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
                pending_lfn_csums.push(slot[LFN_CHECKSUM]);
                continue;
            }
            let expected_csum = short_name_checksum(&slot[DIR_NAME..DIR_NAME + 11]);
            if !pending_lfn_csums.is_empty()
                && pending_lfn_csums.iter().any(|&c| c != expected_csum)
            {
                unsafe_state = true;
                issues.push(CheckIssue::warn(
                    "FAT_LFN_CHECKSUM_BAD",
                    false,
                    dir_path.clone(),
                    format!("VFAT LFN checksum mismatch in directory {dir_path}."),
                ));
            }
            pending_lfn_csums.clear();

            if attr & ATTR_VOLUME_ID != 0 {
                continue;
            }
            let name_raw = &slot[DIR_NAME..DIR_NAME + 11];
            let trimmed = String::from_utf8_lossy(name_raw).trim().to_string();
            if trimmed == "." || trimmed == ".." {
                continue;
            }
            let hi = if g.kind == Kind::Fat32 {
                u32::from(le16(slot, DIR_CLUSTER_HI).unwrap_or(0))
            } else {
                0
            };
            let lo = u32::from(le16(slot, DIR_CLUSTER_LO).unwrap_or(0));
            let first_cluster = (hi << 16) | lo;
            let file_size = u64::from(le32(slot, DIR_SIZE).unwrap_or(0));
            let child_path = if dir_path == "/" {
                format!("/{trimmed}")
            } else {
                format!("{dir_path}/{trimmed}")
            };
            if attr & ATTR_DIRECTORY != 0 {
                if first_cluster >= 2 {
                    queue.push_back((Some(first_cluster), child_path));
                }
            } else if first_cluster != 0 {
                follow_chain(
                    first_cluster,
                    &child_path,
                    Some(file_size),
                    &mut issues,
                    &mut unsafe_state,
                );
            }
        }
    }

    // Detect orphan clusters (allocated in FAT, not BAD, not owned by any live chain).
    let mut orphan_clusters = Vec::new();
    for cl in 2..=(g.clusters + 1) {
        let val = read_fat_entry(g.kind, &working_fat, cl as usize);
        if !is_free(val) && !is_bad(g.kind, val) && !owner.contains_key(&cl) {
            orphan_clusters.push(cl);
        }
    }
    let can_reclaim = !unsafe_state && !orphan_clusters.is_empty();
    if !orphan_clusters.is_empty() {
        issues.push(CheckIssue::warn(
            "FAT_ORPHAN_CLUSTERS",
            !unsafe_state,
            format!("{} cluster(s)", orphan_clusters.len()),
            format!(
                "{} cluster(s) are allocated in the FAT but unreferenced by any live file or directory (first: {}).",
                orphan_clusters.len(),
                orphan_clusters[0]
            ),
        ));
    }

    let mut fat_modified = false;
    if can_reclaim {
        for &cl in &orphan_clusters {
            write_fat_entry(g.kind, &mut working_fat, cl as usize, 0);
        }
        fat_modified = true;
    }

    // Emit FAT copy write patches.
    if fat_modified || fat_copy_mismatch {
        for copy_idx in 0..u64::from(g.fat_copies) {
            if fat_modified || raw_fats[copy_idx as usize] != working_fat {
                let code = if fat_modified && !fat_copy_mismatch {
                    "FAT_RECLAIM_ORPHAN_CLUSTERS"
                } else {
                    "FAT_SYNC_COPIES"
                };
                patches.push(RepairPatch {
                    offset: g.fat_offset + copy_idx * g.fat_bytes,
                    bytes: working_fat.clone(),
                    code: code.into(),
                    location: format!("FAT copy {}", copy_idx + 1),
                    detail: format!(
                        "Updated FAT copy {} (synced and/or reclaimed orphan clusters).",
                        copy_idx + 1
                    ),
                });
            }
        }
    }

    // Check and optionally repair FAT32 FSInfo sector (plus backup FSInfo).
    if g.kind == Kind::Fat32 {
        let fsinfo_sec = u64::from(le16(&primary_head, FS_INFO).unwrap_or(0));
        if fsinfo_sec != 0 && fsinfo_sec != 0xffff {
            let mut free_count = 0u32;
            let mut next_free = u32::MAX;
            for cl in 2..=(g.clusters + 1) {
                if is_free(read_fat_entry(g.kind, &working_fat, cl as usize)) {
                    free_count += 1;
                    if next_free == u32::MAX {
                        next_free = cl;
                    }
                }
            }
            let fsinfo_off = fsinfo_sec * sector;
            if let Some(mut s) = read_bytes(reader, fsinfo_off, sector)
                && s.len() >= 512
            {
                let sig_ok = le32(&s, FSINFO_LEAD) == Some(FSINFO_LEAD_SIG)
                    && le32(&s, FSINFO_STRUCT) == Some(FSINFO_STRUCT_SIG)
                    && le32(&s, FSINFO_TRAIL) == Some(FSINFO_TRAIL_SIG);
                let stored_free = le32(&s, FSINFO_FREE_COUNT).unwrap_or(u32::MAX);
                let free_mismatch =
                    stored_free != free_count && (stored_free != u32::MAX || fat_modified);
                if !sig_ok {
                    issues.push(CheckIssue::warn(
                        "FAT_FSINFO_DAMAGED",
                        true,
                        format!("FSInfo sector {fsinfo_sec}"),
                        "FAT32 FSInfo sector has invalid signatures.",
                    ));
                } else if free_mismatch {
                    issues.push(CheckIssue::warn(
                        "FAT_FSINFO_FREE_COUNT_MISMATCH",
                        true,
                        format!("FSInfo sector {fsinfo_sec}"),
                        format!("FAT32 FSInfo free count is {stored_free}, actual free clusters is {free_count}."),
                    ));
                }
                if !unsafe_state && (!sig_ok || free_mismatch || fat_modified) {
                    put_le32(&mut s, FSINFO_LEAD, FSINFO_LEAD_SIG);
                    put_le32(&mut s, FSINFO_STRUCT, FSINFO_STRUCT_SIG);
                    put_le32(&mut s, FSINFO_FREE_COUNT, free_count);
                    put_le32(&mut s, FSINFO_NEXT_FREE, next_free);
                    put_le32(&mut s, FSINFO_TRAIL, FSINFO_TRAIL_SIG);
                    patches.push(RepairPatch {
                        offset: fsinfo_off,
                        bytes: s.clone(),
                        code: "FAT_FIX_FSINFO".into(),
                        location: format!("FSInfo sector {fsinfo_sec}"),
                        detail: format!(
                            "Updated FAT32 FSInfo (free_count={free_count}, next_free={next_free})."
                        ),
                    });
                    // Sync backup FSInfo right after backup boot sector if standard layout.
                    let bkp_sec = u64::from(le16(&primary_head, BACKUP_BOOT).unwrap_or(0));
                    if bkp_sec != 0 && bkp_sec != 0xffff && fsinfo_sec == 1 {
                        patches.push(RepairPatch {
                            offset: (bkp_sec + 1) * sector,
                            bytes: s,
                            code: "FAT_FIX_FSINFO".into(),
                            location: format!("backup FSInfo sector {}", bkp_sec + 1),
                            detail: format!(
                                "Synchronized backup FAT32 FSInfo sector {}.",
                                bkp_sec + 1
                            ),
                        });
                    }
                }
            }
        }
    }

    FsCheckOutcome {
        filesystem: fs_label,
        repair_supported: true,
        issues,
        patches,
        warnings,
        partition_table: None,
    }
}

fn check_exfat(reader: &BlockReader, main_geom: Option<boot::Geometry>) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let mut patches = Vec::new();
    let warnings = Vec::new();

    // Determine sector size from main boot sector or backup region scan.
    let sector = if let Some(ref g) = main_geom {
        u64::from(g.bytes_per_sector)
    } else {
        let mut found = None;
        for shift in 9..=12u32 {
            let s = 1u64 << shift;
            if let Some(reg) = read_bytes(reader, 12 * s, 12 * s)
                && let Some(b) = boot::recognize(&reg)
                && b.kind == Kind::Exfat
            {
                found = Some(s);
                break;
            }
        }
        let Some(s) = found else {
            return FsCheckOutcome {
                filesystem: "exfat".into(),
                repair_supported: false,
                issues: vec![CheckIssue::error(
                    "EXFAT_BOOT_DAMAGED",
                    false,
                    "sector 0",
                    "No valid exFAT main or backup boot region found.",
                )],
                patches,
                warnings,
                partition_table: None,
            };
        };
        s
    };

    let region_len = sector * 12;
    let Some(mut main_reg) = read_bytes(reader, 0, region_len) else {
        return FsCheckOutcome {
            filesystem: "exfat".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "EXFAT_TRUNCATED",
                false,
                "sector 0",
                "Source is smaller than the exFAT main boot region.",
            )],
            patches,
            warnings,
            partition_table: None,
        };
    };
    let backup_reg_opt = read_bytes(reader, region_len, region_len);
    let main_parsed = boot::recognize(&main_reg).filter(|b| b.kind == Kind::Exfat);
    let main_ok = main_parsed.is_some() && exfat_region_ok(&main_reg, sector as usize);
    let backup_ok = backup_reg_opt.as_ref().is_some_and(|b| {
        boot::recognize(b).is_some_and(|p| p.kind == Kind::Exfat)
            && exfat_region_ok(b, sector as usize)
    });

    let mut need_main_write = false;
    let mut need_backup_write = false;

    let g = if main_ok {
        let mut bk_reg_mismatch = false;
        if let Some(ref bk) = backup_reg_opt {
            if !backup_ok {
                bk_reg_mismatch = true;
                issues.push(CheckIssue::warn(
                    "EXFAT_BACKUP_BOOT_DAMAGED",
                    true,
                    "sectors 12..24",
                    "exFAT backup boot region failed checksum or signature check.",
                ));
            } else {
                // Compare sectors 0..11 ignoring VolumeFlags (106..108) and PercentInUse (112).
                let mut m_cmp = main_reg[..(sector * 11) as usize].to_vec();
                let mut b_cmp = bk[..(sector * 11) as usize].to_vec();
                for buf in [&mut m_cmp, &mut b_cmp] {
                    buf[EXFAT_VOLUME_FLAGS] = 0;
                    buf[EXFAT_VOLUME_FLAGS + 1] = 0;
                    buf[EXFAT_PERCENT_IN_USE] = 0;
                }
                if m_cmp != b_cmp {
                    bk_reg_mismatch = true;
                    issues.push(CheckIssue::warn(
                        "EXFAT_BOOT_COPIES_DIFFER",
                        true,
                        "sectors 0..12 vs 12..24",
                        "exFAT main and backup boot regions differ.",
                    ));
                }
            }
        }
        if bk_reg_mismatch {
            need_backup_write = true;
        }
        main_parsed.unwrap().geometry
    } else if backup_ok {
        let bk = backup_reg_opt.as_ref().unwrap();
        main_reg = bk.clone();
        need_main_write = true;
        issues.push(CheckIssue::error(
            "EXFAT_MAIN_BOOT_DAMAGED",
            true,
            "sectors 0..12",
            "exFAT main boot region is damaged or fails checksum; valid backup boot region found at sector 12.",
        ));
        boot::recognize(&main_reg).unwrap().geometry
    } else if let Some(parsed) = main_parsed {
        // Geometry parses cleanly; only sector 11 checksum(s) failed.
        seal_exfat_region(&mut main_reg, sector as usize);
        need_main_write = true;
        need_backup_write = true;
        issues.push(CheckIssue::error(
            "EXFAT_BOOT_CHECKSUM_BAD",
            true,
            "sector 11 / sector 23",
            "exFAT boot region checksum failed, though main boot sector geometry is valid.",
        ));
        parsed.geometry
    } else {
        return FsCheckOutcome {
            filesystem: "exfat".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "EXFAT_BOOT_DAMAGED",
                false,
                "sectors 0..24",
                "Both exFAT main and backup boot regions are damaged.",
            )],
            patches,
            warnings,
            partition_table: None,
        };
    };

    let mut unsafe_state = false;
    if g.dirty {
        unsafe_state = true;
        issues.push(CheckIssue::warn(
            "EXFAT_DIRTY_BIT",
            false,
            "VolumeFlags (offset 106)",
            "exFAT VolumeDirty bit is set; run `necrofs dump` first and use native fsck.exfat/chkdsk.",
        ));
    }

    // Read active FAT.
    let fat_off = g.fat_offset + u64::from(g.active_fat) * g.fat_bytes;
    let Some(fat_raw) = read_bytes(reader, fat_off, g.fat_bytes) else {
        issues.push(CheckIssue::error(
            "EXFAT_FAT_UNREADABLE",
            false,
            "FAT",
            "exFAT FAT could not be read.",
        ));
        return FsCheckOutcome {
            filesystem: "exfat".into(),
            repair_supported: true,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    };

    let cb = u64::from(g.cluster_bytes);
    let mut owner: HashMap<u32, String> = HashMap::new();
    let mut unalloc_in_use: BTreeSet<u32> = BTreeSet::new();
    let mut bitmap_stream: Option<(u32, u64)> = None;
    let mut upcase_stream: Option<(u32, u64, u32)> = None;
    let mut set_checksum_patches: Vec<RepairPatch> = Vec::new();

    let mut claim_run =
        |clusters: &[u32], label: &str, issues: &mut Vec<CheckIssue>, unsafe_state: &mut bool| {
            for &c in clusters {
                if !g.valid(c) {
                    *unsafe_state = true;
                    issues.push(CheckIssue::error(
                        "EXFAT_CLUSTER_OUT_OF_RANGE",
                        false,
                        label.to_string(),
                        format!("{label} references out-of-range cluster {c}."),
                    ));
                    continue;
                }
                if let Some(prev) = owner.get(&c)
                    && prev != label
                {
                    *unsafe_state = true;
                    issues.push(CheckIssue::error(
                        "EXFAT_CROSSLINKED_CLUSTER",
                        false,
                        format!("cluster {c}"),
                        format!("Cluster {c} is cross-linked between '{prev}' and '{label}'."),
                    ));
                } else {
                    owner.entry(c).or_insert_with(|| label.to_string());
                }
            }
        };

    let follow_exfat = |first: u32,
                        size: u64,
                        no_fat_chain: bool,
                        label: &str,
                        issues: &mut Vec<CheckIssue>,
                        unsafe_state: &mut bool|
     -> Vec<u32> {
        let mut list = Vec::new();
        if first == 0 {
            return list;
        }
        let need = size.div_ceil(cb);
        if no_fat_chain {
            for k in 0..need {
                let c = first.saturating_add(k as u32);
                if !g.valid(c) {
                    *unsafe_state = true;
                    issues.push(CheckIssue::error(
                        "EXFAT_CLUSTER_OUT_OF_RANGE",
                        false,
                        label.to_string(),
                        format!("{label} contiguous run reaches out-of-range cluster {c}."),
                    ));
                    break;
                }
                list.push(c);
            }
            return list;
        }
        if !g.valid(first) {
            *unsafe_state = true;
            issues.push(CheckIssue::error(
                "EXFAT_CLUSTER_OUT_OF_RANGE",
                false,
                label.to_string(),
                format!("{label} starts at invalid cluster {first}."),
            ));
            return list;
        }
        let mut seen = BTreeSet::new();
        let mut cur = first;
        loop {
            if !seen.insert(cur) {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "EXFAT_CHAIN_CYCLE",
                    false,
                    label.to_string(),
                    format!("exFAT cluster chain for {label} loops back to cluster {cur}."),
                ));
                break;
            }
            list.push(cur);
            if list.len() > g.entries() {
                *unsafe_state = true;
                break;
            }
            let next = read_fat_entry(Kind::Exfat, &fat_raw, cur as usize);
            if is_end(Kind::Exfat, next) {
                break;
            } else if is_free(next) {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "EXFAT_CHAIN_TRUNCATED",
                    false,
                    label.to_string(),
                    format!("exFAT cluster chain for {label} terminates at FREE entry."),
                ));
                break;
            } else if is_bad(Kind::Exfat, next) || !g.valid(next) {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "EXFAT_CHAIN_OUT_OF_RANGE",
                    false,
                    label.to_string(),
                    format!("exFAT cluster chain for {label} links to invalid entry {next:#x}."),
                ));
                break;
            }
            cur = next;
        }
        list
    };

    // Walk directory tree starting at root_cluster.
    let mut visited_dirs: BTreeSet<u32> = BTreeSet::new();
    let mut queue: VecDeque<(u32, bool, u64, String)> = VecDeque::new();
    queue.push_back((g.root_cluster, false, 0, "/".into()));
    let mut entries_seen = 0usize;

    while let Some((dir_first, no_chain, dir_size, dir_path)) = queue.pop_front() {
        if !visited_dirs.insert(dir_first) || visited_dirs.len() > MAX_DIR_CLUSTERS {
            continue;
        }
        let clusters = follow_exfat(
            dir_first,
            dir_size,
            no_chain,
            &dir_path,
            &mut issues,
            &mut unsafe_state,
        );
        claim_run(&clusters, &dir_path, &mut issues, &mut unsafe_state);
        let mut dir_bytes = Vec::with_capacity(clusters.len() * g.cluster_bytes as usize);
        let mut entry_offsets: Vec<u64> =
            Vec::with_capacity(clusters.len() * (g.cluster_bytes as usize / DIR_ENTRY));
        for cl in &clusters {
            if let Some(off) = g.cluster_offset(*cl)
                && let Some(data) = read_bytes(reader, off, cb)
            {
                for k in 0..(cb as usize / DIR_ENTRY) {
                    entry_offsets.push(off + (k * DIR_ENTRY) as u64);
                }
                dir_bytes.extend_from_slice(&data);
            }
        }

        let count = dir_bytes.len() / DIR_ENTRY;
        let mut i = 0usize;
        while i < count {
            entries_seen += 1;
            if entries_seen > MAX_DIR_ENTRIES {
                unsafe_state = true;
                break;
            }
            let e = &dir_bytes[i * DIR_ENTRY..(i + 1) * DIR_ENTRY];
            match e[EX_TYPE] {
                0x00 => break,
                EX_BITMAP if dir_path == "/" => {
                    let fc = le32(e, EX_FIRST_CLUSTER).unwrap_or(0);
                    let len = le64(e, EX_DATA_LENGTH).unwrap_or(0);
                    bitmap_stream = Some((fc, len));
                    let cls = follow_exfat(
                        fc,
                        len,
                        true,
                        "/$AllocationBitmap",
                        &mut issues,
                        &mut unsafe_state,
                    );
                    claim_run(&cls, "/$AllocationBitmap", &mut issues, &mut unsafe_state);
                }
                EX_UPCASE if dir_path == "/" => {
                    let fc = le32(e, EX_FIRST_CLUSTER).unwrap_or(0);
                    let len = le64(e, EX_DATA_LENGTH).unwrap_or(0);
                    let csum = le32(e, EX_UPCASE_CHECKSUM).unwrap_or(0);
                    upcase_stream = Some((fc, len, csum));
                    let cls =
                        follow_exfat(fc, len, true, "/$UpCase", &mut issues, &mut unsafe_state);
                    claim_run(&cls, "/$UpCase", &mut issues, &mut unsafe_state);
                }
                EX_FILE => {
                    let sec_cnt = usize::from(e[EX_SECONDARY_COUNT]);
                    if !(2..=18).contains(&sec_cnt) || i + sec_cnt >= count {
                        unsafe_state = true;
                        issues.push(CheckIssue::error(
                            "EXFAT_BROKEN_ENTRY_SET",
                            false,
                            format!("{dir_path} entry {i}"),
                            "exFAT file entry set has invalid secondary count.",
                        ));
                        i += 1;
                        continue;
                    }
                    let raw_set = &dir_bytes[i * DIR_ENTRY..(i + 1 + sec_cnt) * DIR_ENTRY];
                    let stream = &raw_set[DIR_ENTRY..2 * DIR_ENTRY];
                    let valid_structure = stream[EX_TYPE] == EX_STREAM
                        && (0..sec_cnt - 1).all(|k| raw_set[(2 + k) * DIR_ENTRY] == EX_NAME);
                    if !valid_structure {
                        unsafe_state = true;
                        issues.push(CheckIssue::error(
                            "EXFAT_BROKEN_ENTRY_SET",
                            false,
                            format!("{dir_path} entry {i}"),
                            "exFAT file entry set has unexpected secondary entry types.",
                        ));
                        i += 1;
                        continue;
                    }
                    let stored_csum = le16(e, EX_SET_CHECKSUM).unwrap_or(0);
                    let expected_csum = exfat::set_checksum(raw_set);
                    if stored_csum != expected_csum {
                        issues.push(CheckIssue::warn(
                            "EXFAT_SET_CHECKSUM_BAD",
                            true,
                            format!("{dir_path} entry {i}"),
                            format!(
                                "exFAT directory entry SetChecksum mismatch (stored {stored_csum:#06x}, expected {expected_csum:#06x})."
                            ),
                        ));
                        if let Some(&disk_off) = entry_offsets.get(i) {
                            set_checksum_patches.push(RepairPatch {
                                offset: disk_off + EX_SET_CHECKSUM as u64,
                                bytes: expected_csum.to_le_bytes().to_vec(),
                                code: "EXFAT_FIX_SET_CHECKSUM".into(),
                                location: format!("{dir_path} entry {i}"),
                                detail: format!(
                                    "Recomputed exFAT SetChecksum ({expected_csum:#06x})."
                                ),
                            });
                        }
                    }
                    let flags = stream[EX_FLAGS];
                    let nfc = flags & EX_NO_FAT_CHAIN != 0;
                    let fc = le32(stream, EX_FIRST_CLUSTER).unwrap_or(0);
                    let data_len = le64(stream, EX_DATA_LENGTH).unwrap_or(0);
                    let is_dir = le16(e, EX_ATTRIBUTES).unwrap_or(0) & 0x10 != 0;
                    let name_len = usize::from(stream[EX_NAME_LENGTH]);
                    let mut units = Vec::with_capacity(name_len);
                    for k in 0..sec_cnt - 1 {
                        let ne = &raw_set[(2 + k) * DIR_ENTRY..(3 + k) * DIR_ENTRY];
                        for c in 0..EX_NAME_PER_ENTRY {
                            if units.len() < name_len {
                                units.push(le16(ne, EX_NAME_CHARS + c * 2).unwrap_or(0));
                            }
                        }
                    }
                    let name = String::from_utf16_lossy(&units);
                    let child_path = if dir_path == "/" {
                        format!("/{name}")
                    } else {
                        format!("{dir_path}/{name}")
                    };
                    if is_dir && fc >= 2 {
                        queue.push_back((fc, nfc, data_len, child_path));
                    } else if fc >= 2 && data_len > 0 {
                        let cls = follow_exfat(
                            fc,
                            data_len,
                            nfc,
                            &child_path,
                            &mut issues,
                            &mut unsafe_state,
                        );
                        claim_run(&cls, &child_path, &mut issues, &mut unsafe_state);
                    }
                    i += 1 + sec_cnt;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
    }

    // Verify Up-case table checksum if present.
    if let Some((fc, len, expected_csum)) = upcase_stream
        && let Some(off) = g.cluster_offset(fc)
        && let Some(raw) = read_bytes(reader, off, len)
    {
        let calc = exfat::table_checksum(&raw);
        if calc != expected_csum {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "EXFAT_UPCASE_CHECKSUM_BAD",
                false,
                "/$UpCase",
                format!("exFAT Up-case table checksum mismatch (stored {expected_csum:#010x}, computed {calc:#010x})."),
            ));
        }
    }

    // Read and verify Allocation Bitmap against live cluster ownership.
    let mut bitmap_patch: Option<RepairPatch> = None;
    let mut percent_in_use: Option<u8> = None;
    if let Some((bm_fc, bm_len)) = bitmap_stream
        && let Some(bm_off) = g.cluster_offset(bm_fc)
        && let Some(mut bm) = read_bytes(reader, bm_off, bm_len)
    {
        let mut orphan_clusters = Vec::new();
        for cl in 2..=(g.clusters + 1) {
            let bit_idx = (cl - 2) as usize;
            let byte_idx = bit_idx / 8;
            let bit = 1u8 << (bit_idx % 8);
            let marked = bm.get(byte_idx).is_some_and(|b| b & bit != 0);
            let used = owner.contains_key(&cl);
            if used && !marked && unalloc_in_use.insert(cl) {
                unsafe_state = true;
                issues.push(CheckIssue::error(
                    "EXFAT_UNALLOCATED_IN_USE",
                    false,
                    format!("cluster {cl}"),
                    format!("Cluster {cl} is referenced by a live file/stream but marked free in Allocation Bitmap."),
                ));
            } else if marked && !used {
                orphan_clusters.push(cl);
            }
        }
        if !orphan_clusters.is_empty() {
            issues.push(CheckIssue::warn(
                "EXFAT_ORPHAN_BITMAP_BITS",
                !unsafe_state,
                format!("{} cluster(s)", orphan_clusters.len()),
                format!(
                    "{} cluster(s) are marked allocated in exFAT Allocation Bitmap but unused (first: {}).",
                    orphan_clusters.len(),
                    orphan_clusters[0]
                ),
            ));
            if !unsafe_state {
                for &cl in &orphan_clusters {
                    let bit_idx = (cl - 2) as usize;
                    if let Some(byte) = bm.get_mut(bit_idx / 8) {
                        *byte &= !(1u8 << (bit_idx % 8));
                    }
                }
                let used_count = owner.len() as u64;
                let pct = ((used_count * 100) / u64::from(g.clusters.max(1))).min(100) as u8;
                percent_in_use = Some(pct);
                bitmap_patch = Some(RepairPatch {
                    offset: bm_off,
                    bytes: bm,
                    code: "EXFAT_RECLAIM_ORPHAN_BITS".into(),
                    location: "/$AllocationBitmap".into(),
                    detail: format!(
                        "Cleared {} orphan cluster bit(s) in exFAT Allocation Bitmap.",
                        orphan_clusters.len()
                    ),
                });
            }
        }
    } else {
        issues.push(CheckIssue::error(
            "EXFAT_BITMAP_MISSING",
            false,
            "root directory",
            "exFAT Allocation Bitmap entry (0x81) is missing or unreadable.",
        ));
    }

    if let Some(pct) = percent_in_use {
        main_reg[EXFAT_PERCENT_IN_USE] = pct;
        need_main_write = true;
        need_backup_write = true;
    }
    if need_main_write {
        patches.push(RepairPatch {
            offset: 0,
            bytes: main_reg.clone(),
            code: "EXFAT_REPAIR_MAIN_BOOT".into(),
            location: "sectors 0..12".into(),
            detail: "Updated/restored exFAT main boot region and sector 11 checksum.".into(),
        });
    }
    if need_backup_write {
        patches.push(RepairPatch {
            offset: region_len,
            bytes: main_reg,
            code: "EXFAT_SYNC_BACKUP_BOOT".into(),
            location: "sectors 12..24".into(),
            detail: "Synchronized exFAT backup boot region from main boot region.".into(),
        });
    }
    if let Some(bp) = bitmap_patch {
        patches.push(bp);
    }
    patches.extend(set_checksum_patches);
    let _ = BTreeMap::<u32, u32>::new();

    FsCheckOutcome {
        filesystem: "exfat".into(),
        repair_supported: true,
        issues,
        patches,
        warnings,
        partition_table: None,
    }
}
