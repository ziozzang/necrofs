//! Read-only integrity checker for SquashFS v4.0 volumes.

use super::{CheckIssue, FsCheckOutcome};
use crate::{
    fs_squashfs::{SharedReader, volume::SquashVolume},
    progress::Progress,
    safety::reader::BlockReader,
};

pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let mut media = SharedReader(reader);
    let silent = Progress::monitored(std::sync::Arc::default());
    let warnings = vec![
        "READONLY_FS: SquashFS is a read-only compressed filesystem (READONLY_FS_REPAIR_UNSUPPORTED)."
            .into(),
    ];
    match SquashVolume::open(&mut media, &silent) {
        Ok(vol) => {
            let mut issues: Vec<CheckIssue> = vol
                .check_issues
                .iter()
                .map(|(code, loc, detail)| CheckIssue::error(code, false, loc, detail))
                .collect();
            issues.push(CheckIssue::info(
                "SQUASHFS_CHECK_SUMMARY",
                "superblock",
                format!(
                    "SquashFS 4.0 compression={}, block_size={} B, inodes={}, bytes_used={}.",
                    vol.sb.compression_name, vol.sb.block_size, vol.sb.inodes, vol.sb.bytes_used
                ),
            ));
            FsCheckOutcome {
                filesystem: "squashfs".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            }
        }
        Err(e) => FsCheckOutcome {
            filesystem: "squashfs".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "SQUASHFS_VOLUME_INVALID",
                false,
                "offset 0",
                e.to_string(),
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        },
    }
}
