//! Read-only integrity checkers for ISO 9660 and UDF optical volumes.

use super::{CheckIssue, FsCheckOutcome};
use crate::{
    fs_iso::{SharedReader, iso9660::IsoVolume, udf::UdfVolume},
    progress::Progress,
    safety::reader::BlockReader,
};

pub(crate) fn check_iso9660(reader: &BlockReader) -> FsCheckOutcome {
    let mut media = SharedReader(reader);
    let silent = Progress::monitored(std::sync::Arc::default());
    let warnings = vec![
        "READONLY_FS: ISO 9660 is a read-only optical filesystem (READONLY_FS_REPAIR_UNSUPPORTED)."
            .into(),
    ];
    match IsoVolume::open(&mut media, &silent) {
        Ok(vol) => {
            let mut issues: Vec<CheckIssue> = vol
                .check_issues
                .iter()
                .map(|(code, loc, detail)| CheckIssue::error(code, false, loc, detail))
                .collect();
            issues.push(CheckIssue::info(
                "ISO_CHECK_SUMMARY",
                "volume descriptors",
                format!(
                    "ISO 9660 block_size={} B, space={} blocks, joliet={}, rock_ridge={}.",
                    vol.block_size, vol.volume_space_blocks, vol.has_joliet, vol.has_rock_ridge
                ),
            ));
            FsCheckOutcome {
                filesystem: "iso9660".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            }
        }
        Err(e) => FsCheckOutcome {
            filesystem: "iso9660".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "ISO_VOLUME_INVALID",
                false,
                "offset 32768",
                e.to_string(),
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        },
    }
}

pub(crate) fn check_udf(reader: &BlockReader) -> FsCheckOutcome {
    let mut media = SharedReader(reader);
    let silent = Progress::monitored(std::sync::Arc::default());
    let warnings = vec![
        "READONLY_FS: UDF is a read-only optical filesystem (READONLY_FS_REPAIR_UNSUPPORTED)."
            .into(),
    ];
    match UdfVolume::open(&mut media, &silent) {
        Ok(vol) => {
            let mut issues: Vec<CheckIssue> = vol
                .check_issues
                .iter()
                .map(|(code, loc, detail)| CheckIssue::error(code, false, loc, detail))
                .collect();
            issues.push(CheckIssue::info(
                "UDF_CHECK_SUMMARY",
                "VDS / FSD",
                format!(
                    "UDF {} block_size={} B, partition start={} len={}.",
                    vol.nsr_version, vol.block_size, vol.part_start, vol.part_len
                ),
            ));
            FsCheckOutcome {
                filesystem: "udf".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            }
        }
        Err(e) => FsCheckOutcome {
            filesystem: "udf".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "UDF_VOLUME_INVALID",
                false,
                "AVDP / VDS",
                e.to_string(),
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        },
    }
}
