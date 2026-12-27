//! MBR and Protective MBR boot-flag checks and safe repair planning.

use super::{BootIssue, BootPartitionInfo, SectorPatch};
use crate::part::{gpt, mbr};

/// Result of inspecting MBR active flags or GPT Protective MBR state.
#[derive(Clone, Debug, Default)]
pub(crate) struct MbrInspection {
    pub issues: Vec<BootIssue>,
    pub sector_patches: Vec<SectorPatch>,
}

fn is_bootable_mbr_entry(entry: &crate::part::PartEntry, info: Option<&BootPartitionInfo>) -> bool {
    if matches!(entry.mbr_type, 0x05 | 0x0F | 0x85 | 0x82 | 0x00 | 0xEE) {
        return false;
    }
    if matches!(
        entry.mbr_type,
        0x07 | 0x0B | 0x0C | 0x0E | 0x83 | 0xEF | 0x06
    ) {
        return true;
    }
    info.is_some_and(|p| {
        matches!(
            p.fs.as_str(),
            "fat12" | "fat16" | "fat32" | "ntfs" | "ext2" | "ext3" | "ext4" | "xfs" | "btrfs"
        )
    })
}

/// Inspect Protective MBR on GPT disks.
pub(crate) fn inspect_protective_mbr(gpt_state: &gpt::GptState) -> MbrInspection {
    let mut out = MbrInspection::default();
    if gpt_state.protective_mbr_ok {
        return out;
    }
    let repairable = gpt_state.primary_ok || gpt_state.backup_ok;
    out.issues.push(BootIssue::error(
        "MBR_PROTECTIVE_MISSING",
        "disk",
        "LBA 0",
        if repairable {
            "GPT disk is missing a valid Protective MBR (0xEE entry and 0x55AA signature)."
        } else {
            "GPT disk is missing a valid Protective MBR and neither GPT copy passed CRC verification."
        },
        repairable,
    ));
    if repairable {
        let total_sectors = gpt_state.disk_size / u64::from(gpt_state.sector_size.max(512));
        let sector = gpt::build_protective_mbr(total_sectors, gpt_state.boot_code.as_ref());
        out.sector_patches.push(SectorPatch {
            offset: 0,
            bytes: sector.to_vec(),
            code: "MBR_PROTECTIVE_MISSING".into(),
            os: "disk".into(),
            location: "LBA 0".into(),
            detail: "Restore Protective MBR (0xEE partition entry and 0x55AA signature).".into(),
        });
    }
    out
}

/// Inspect active (`0x80`) boot flags on MBR disks.
pub(crate) fn inspect_mbr_flags(
    mbr_state: &mbr::MbrState,
    partitions: &[BootPartitionInfo],
) -> MbrInspection {
    let mut out = MbrInspection::default();
    if mbr_state.entries.is_empty() {
        return out;
    }
    let active: Vec<&crate::part::PartEntry> =
        mbr_state.entries.iter().filter(|e| e.bootable).collect();

    if active.len() == 1 {
        return out;
    }

    if active.is_empty() {
        let candidates: Vec<&crate::part::PartEntry> = mbr_state
            .entries
            .iter()
            .filter(|e| {
                let info = partitions.iter().find(|p| p.number == e.number);
                is_bootable_mbr_entry(e, info)
            })
            .collect();
        let repairable = candidates.len() == 1;
        let detail = if repairable {
            format!(
                "No MBR partition has the active (0x80) boot flag; partition {} is the single bootable candidate.",
                candidates[0].number
            )
        } else if candidates.is_empty() {
            "No MBR partition has the active (0x80) boot flag and no bootable partition candidate was found.".into()
        } else {
            let nums: Vec<String> = candidates.iter().map(|e| e.number.to_string()).collect();
            format!(
                "No MBR partition has the active (0x80) boot flag; multiple bootable candidates exist ({}).",
                nums.join(", ")
            )
        };
        out.issues.push(BootIssue::error(
            "MBR_NO_ACTIVE_PARTITION",
            "disk",
            "LBA 0",
            detail,
            repairable,
        ));
        if repairable {
            let target_num = candidates[0].number;
            let mut updated = mbr_state.clone();
            for e in &mut updated.entries {
                e.bootable = e.number == target_num;
            }
            if let Ok(writes) = mbr::encode_writes(&updated)
                && let Some(lba0) = writes.into_iter().find(|w| w.offset == 0)
            {
                out.sector_patches.push(SectorPatch {
                    offset: 0,
                    bytes: lba0.bytes,
                    code: "MBR_NO_ACTIVE_PARTITION".into(),
                    os: "disk".into(),
                    location: format!("LBA 0 (partition:{target_num})"),
                    detail: format!("Set active boot flag (0x80) on MBR partition {target_num}."),
                });
            }
        }
    } else {
        let nums: Vec<String> = active.iter().map(|e| e.number.to_string()).collect();
        out.issues.push(BootIssue::error(
            "MBR_MULTIPLE_ACTIVE_PARTITIONS",
            "disk",
            "LBA 0",
            format!(
                "Multiple MBR partitions have the active (0x80) boot flag set ({}); leaving unchanged because choosing the boot partition is ambiguous.",
                nums.join(", ")
            ),
            false,
        ));
    }
    out
}
