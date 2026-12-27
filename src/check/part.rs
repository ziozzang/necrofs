//! GPT and MBR partition table integrity checker (and safe GPT backup/primary restoration).
//!
//! Reuses `crate::part::gpt` and `crate::part::mbr` so CRC-32 checks, Protective MBR checks,
//! and encoded GPT repairs share a single implementation.

use super::{CheckIssue, FsCheckOutcome, RepairPatch, le32};
use crate::part::{gpt, mbr};
use crate::safety::reader::BlockReader;
use serde::Serialize;
use std::collections::BTreeSet;

/// Serialized partition-table summary included in whole-disk `necrofs check` reports.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct PartCheckSummary {
    pub scheme: &'static str,
    pub sector_size: u32,
    pub partitions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protective_mbr_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copies_differ: Option<bool>,
}

/// Quickly test whether `reader` carries a GPT signature (at LBA 1 or last LBA) or a valid MBR.
pub(crate) fn has_partition_table(reader: &BlockReader) -> bool {
    let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
    let sizes = [512u32, 4096u32];
    if matches!(gpt::read(&read_at, reader.length, &sizes), Ok(Some(_))) {
        return true;
    }
    matches!(mbr::read(&read_at, reader.length, 512), Ok(Some(_)))
}

/// Check GPT or MBR partition table integrity and plan safe GPT restoration if applicable.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
    let reported = reader.sector_size();
    let sizes: Vec<u32> = match reported {
        4096 => vec![4096, 512],
        _ => vec![512, 4096],
    };

    if let Ok(Some((state, _damaged))) = gpt::read(&read_at, reader.length, &sizes) {
        return check_gpt(state);
    }
    if let Ok(Some(state)) = mbr::read(&read_at, reader.length, 512) {
        return check_mbr(reader, state);
    }
    FsCheckOutcome {
        filesystem: "partition_table".into(),
        repair_supported: false,
        issues: vec![CheckIssue::error(
            "PARTITION_TABLE_DAMAGED",
            false,
            "LBA 0",
            "No valid GPT or MBR partition table could be parsed.",
        )],
        patches: Vec::new(),
        warnings: Vec::new(),
        partition_table: None,
    }
}

fn check_entries_bounds_and_overlaps(
    entries: &[crate::part::PartEntry],
    min_lba: u64,
    max_lba: u64,
    issues: &mut Vec<CheckIssue>,
) -> bool {
    let mut unsafe_found = false;
    for e in entries {
        if e.end_lba < e.start_lba || e.start_lba < min_lba || e.end_lba > max_lba {
            unsafe_found = true;
            issues.push(CheckIssue::error(
                "PARTITION_OUT_OF_RANGE",
                false,
                format!("partition {}", e.number),
                format!(
                    "Partition {} LBAs [{}..={}] fall outside usable range [{min_lba}..={max_lba}].",
                    e.number, e.start_lba, e.end_lba
                ),
            ));
        }
    }
    for (i, a) in entries.iter().enumerate() {
        for b in entries.iter().skip(i + 1) {
            if a.start_lba <= b.end_lba && b.start_lba <= a.end_lba {
                unsafe_found = true;
                issues.push(CheckIssue::error(
                    "PARTITION_OVERLAP",
                    false,
                    format!("partitions {} and {}", a.number, b.number),
                    format!(
                        "Partition {} [{}..={}] overlaps partition {} [{}..={}].",
                        a.number, a.start_lba, a.end_lba, b.number, b.start_lba, b.end_lba
                    ),
                ));
            }
        }
    }
    unsafe_found
}

fn check_gpt(state: gpt::GptState) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let mut patches = Vec::new();
    let can_restore = state.primary_ok || state.backup_ok || state.backup_lba_stale;
    let total_sectors = state.disk_size / u64::from(state.sector_size);
    let t_secs =
        gpt::table_sectors(state.entry_count, state.entry_size, state.sector_size).unwrap_or(32);
    let first_usable = 2 + t_secs;
    let last_usable = total_sectors.saturating_sub(2 + t_secs);

    let entry_unsafe = if can_restore {
        check_entries_bounds_and_overlaps(&state.entries, first_usable, last_usable, &mut issues)
    } else {
        false
    };

    if !state.primary_ok && !state.backup_ok && !state.backup_lba_stale {
        issues.push(CheckIssue::error(
            "PARTITION_TABLE_DAMAGED",
            false,
            "LBA 1 / last LBA",
            "Both Primary and Backup GPT headers or entry arrays failed CRC32 validation.",
        ));
    } else {
        let repairable = !entry_unsafe;
        if !state.primary_ok {
            issues.push(CheckIssue::error(
                "GPT_PRIMARY_DAMAGED",
                repairable,
                "LBA 1",
                "Primary GPT header or entry array failed CRC32 validation; valid Backup GPT is intact.",
            ));
        }
        if !state.backup_ok && !state.backup_lba_stale {
            issues.push(CheckIssue::error(
                "GPT_BACKUP_DAMAGED",
                repairable,
                format!("LBA {}", total_sectors.saturating_sub(1)),
                "Backup GPT header or entry array failed CRC32 validation; valid Primary GPT is intact.",
            ));
        }
        if state.backup_lba_stale {
            issues.push(CheckIssue::warn(
                "GPT_BACKUP_LBA_STALE",
                repairable,
                format!("LBA {}", total_sectors.saturating_sub(1)),
                "Backup GPT does not sit at the end of the disk.",
            ));
        }
        if state.copies_differ {
            issues.push(CheckIssue::warn(
                "GPT_COPIES_DIFFER",
                repairable,
                "Primary vs Backup GPT",
                "Primary and Backup GPT entry arrays have different CRC32 checksums.",
            ));
        }
        if !state.protective_mbr_ok {
            issues.push(CheckIssue::warn(
                "GPT_WITHOUT_PROTECTIVE_MBR",
                repairable,
                "LBA 0",
                "LBA 0 lacks a valid Protective MBR (type 0xEE with 0x55AA signature).",
            ));
        }

        let needs_repair = !state.primary_ok
            || !state.backup_ok
            || state.backup_lba_stale
            || state.copies_differ
            || !state.protective_mbr_ok;
        if needs_repair
            && repairable
            && let Ok((repaired, actions)) = gpt::repair(&state)
            && let Ok(writes) = gpt::encode_writes(&repaired)
        {
            let summary = actions.join(" ");
            for w in writes {
                patches.push(RepairPatch {
                    offset: w.offset,
                    bytes: w.bytes,
                    code: "GPT_REPAIR".into(),
                    location: w.label,
                    detail: summary.clone(),
                });
            }
        }
    }

    let partition_table = Some(PartCheckSummary {
        scheme: "gpt",
        sector_size: state.sector_size,
        partitions: state.entries.len(),
        primary_ok: Some(state.primary_ok),
        backup_ok: Some(state.backup_ok),
        protective_mbr_ok: Some(state.protective_mbr_ok),
        copies_differ: Some(state.copies_differ),
    });

    FsCheckOutcome {
        filesystem: "partition_table".into(),
        repair_supported: true,
        issues,
        patches,
        warnings: Vec::new(),
        partition_table,
    }
}

fn check_mbr(reader: &BlockReader, state: mbr::MbrState) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let max_lba = mbr::last_usable_lba(state.disk_size, state.sector_size);
    check_entries_bounds_and_overlaps(&state.entries, 1, max_lba, &mut issues);

    // Validate extended partition EBR chains if present.
    let sec = u64::from(state.sector_size);
    for e in &state.entries {
        if !matches!(e.mbr_type, 0x05 | 0x0f | 0x85) {
            continue;
        }
        let ext_base = e.start_lba;
        let ext_end = e.end_lba.saturating_add(1);
        let mut at = ext_base;
        let mut seen = BTreeSet::new();
        loop {
            if !seen.insert(at) || seen.len() > 128 {
                issues.push(CheckIssue::error(
                    "EXTENDED_CHAIN_DAMAGED",
                    false,
                    format!("LBA {at}"),
                    "Extended partition EBR chain loops or exceeds 128 records.",
                ));
                break;
            }
            let mut ebr = [0u8; 512];
            if reader
                .read_shared(at.saturating_mul(sec), &mut ebr)
                .is_err()
                || ebr[510..512] != [0x55, 0xaa]
            {
                issues.push(CheckIssue::error(
                    "EXTENDED_CHAIN_DAMAGED",
                    false,
                    format!("LBA {at}"),
                    "Extended Boot Record is unreadable or lacks 0x55AA signature.",
                ));
                break;
            }
            let link_type = ebr[462 + 4];
            let link_start = le32(&ebr, 462 + 8).unwrap_or(0);
            let link_count = le32(&ebr, 462 + 12).unwrap_or(0);
            if link_count == 0 || !matches!(link_type, 0x05 | 0x0f | 0x85) {
                break;
            }
            let next = ext_base.saturating_add(u64::from(link_start));
            if next >= ext_end {
                issues.push(CheckIssue::error(
                    "EXTENDED_CHAIN_DAMAGED",
                    false,
                    format!("LBA {next}"),
                    "Extended Boot Record link points outside the extended partition boundary.",
                ));
                break;
            }
            at = next;
        }
    }

    let partition_table = Some(PartCheckSummary {
        scheme: "mbr",
        sector_size: state.sector_size,
        partitions: state.entries.len(),
        primary_ok: None,
        backup_ok: None,
        protective_mbr_ok: None,
        copies_differ: None,
    });

    FsCheckOutcome {
        filesystem: "partition_table".into(),
        repair_supported: false,
        issues,
        patches: Vec::new(),
        warnings: Vec::new(),
        partition_table,
    }
}
