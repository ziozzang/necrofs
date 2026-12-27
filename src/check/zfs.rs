//! Read-only ZFS pool integrity checker (offline repair refused with `ZFS_REPAIR_UNSUPPORTED`).

use super::{CheckIssue, FsCheckOutcome};
use crate::{fs_zfs::app::open_shared, safety::reader::BlockReader};

/// Check ZFS vdev labels, uberblock ring checksums, and MOS/ZPL block pointer checksums.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let warnings = vec![
        "ZFS_READONLY_CHECK: ZFS offline repair is not supported (ZFS_REPAIR_UNSUPPORTED).".into(),
    ];
    let vol = match open_shared(reader) {
        Ok(v) => v,
        Err(e) => {
            return FsCheckOutcome {
                filesystem: "zfs".into(),
                repair_supported: false,
                issues: vec![CheckIssue::error(
                    "ZFS_POOL_UNREADABLE",
                    false,
                    "vdev labels",
                    format!("Failed to open ZFS pool read-only: {e}"),
                )],
                patches: Vec::new(),
                warnings,
                partition_table: None,
            };
        }
    };
    let mut issues = Vec::new();
    let mut all_warnings = warnings;
    all_warnings.extend(vol.warnings.iter().cloned());

    if vol.config.label_checksum_errors > 0 {
        issues.push(CheckIssue::error(
            "ZFS_LABEL_CHECKSUM_BAD",
            false,
            "vdev labels",
            format!(
                "{} of {} vdev label nvlist(s) failed zio_eck_t checksum verification.",
                vol.config.label_checksum_errors, vol.config.label_count
            ),
        ));
    }
    if vol.config.incomplete_vdev {
        issues.push(CheckIssue::warn(
            "ZFS_MISSING_VDEV",
            false,
            "vdev_tree",
            "Pool uses RAID-Z or multiple top-level vdevs not present on this single image.",
        ));
    }
    for ci in &vol.check_issues {
        if ci.code == "ZFS_ENCRYPTED" {
            issues.push(CheckIssue::warn(ci.code, false, &ci.location, &ci.detail));
        } else {
            issues.push(CheckIssue::error(ci.code, false, &ci.location, &ci.detail));
        }
    }
    issues.push(CheckIssue::info(
        "ZFS_CHECK_SUMMARY",
        format!("pool '{}'", vol.config.name),
        format!(
            "Checked {} block(s) across active txg={} ({} prior uberblock(s), {} dataset/snapshot(s)).",
            vol.checked_blocks,
            vol.active_uber.txg,
            vol.prior_ubers.len(),
            vol.datasets.len()
        ),
    ));

    FsCheckOutcome {
        filesystem: "zfs".into(),
        repair_supported: false,
        issues,
        patches: Vec::new(),
        warnings: all_warnings,
        partition_table: None,
    }
}
