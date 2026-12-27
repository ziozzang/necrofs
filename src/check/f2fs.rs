//! Read-only F2FS integrity checker (`--repair` is honestly refused with `F2FS_REPAIR_UNSUPPORTED`).
//!
//! Validates:
//! - Dual superblocks (`+1024 B` and `+5120 B`), geometry, optional CRC32, and copy agreement.
//! - Dual checkpoint packs (Pack 1 & Pack 2) CRC32s, footer consistency, and status flags.
//! - Root inode NAT resolution, live-tree node/data block bounds, SIT valid-block counts/bitmaps,
//!   and SSA reverse-mapping consistency for live references.

use super::{CheckIssue, FsCheckOutcome};
use crate::fs_f2fs::{
    checkpoint::{self, PackStatus},
    layout::*,
    nat_sit::{SnapshotTables, SsaCache},
    node::F2fsInode,
    superblock::Superblock,
    volume::Volume,
};
use crate::progress::Progress;
use crate::safety::reader::BlockReader;
use std::collections::BTreeSet;

/// Check an F2FS volume strictly read-only. Never plans repair patches.
pub(crate) fn check(reader: &mut BlockReader) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let warnings = vec![
        "F2FS_READONLY_CHECK: F2FS offline repair is not supported (F2FS_REPAIR_UNSUPPORTED)."
            .into(),
    ];

    let sb = match Superblock::read(reader) {
        Ok(sb) => sb,
        Err(e) => {
            issues.push(CheckIssue::error(
                "F2FS_SB_INVALID",
                false,
                "offset +1024 / +5120",
                format!("Neither F2FS superblock copy is usable: {e}"),
            ));
            return FsCheckOutcome {
                filesystem: "f2fs".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            };
        }
    };

    if sb.sb0_status != "ok" {
        issues.push(CheckIssue::error(
            "F2FS_SB0_DAMAGED",
            false,
            "offset +1024 (SB0)",
            format!(
                "Primary F2FS superblock failed validation ({}).",
                sb.sb0_status
            ),
        ));
    }
    if sb.sb1_status != "ok" {
        issues.push(CheckIssue::warn(
            "F2FS_SB1_DAMAGED",
            false,
            "offset +5120 (SB1)",
            format!(
                "Backup F2FS superblock failed validation ({}).",
                sb.sb1_status
            ),
        ));
    }
    if sb.copies_differ {
        issues.push(CheckIssue::error(
            "F2FS_SB_COPIES_DIFFER",
            false,
            "SB0 vs SB1",
            "Primary and backup F2FS superblocks disagree on core geometry or identity fields.",
        ));
    }
    if sb.encrypt_enabled() {
        issues.push(CheckIssue::info(
            "F2FS_ENCRYPT_ENABLED",
            "superblock feature flags",
            "F2FS_FEATURE_ENCRYPT is enabled; encrypted filenames and payloads cannot be decrypted offline without keys.",
        ));
    }

    let cps = match checkpoint::read_dual(reader, &sb) {
        Ok(cps) => cps,
        Err(e) => {
            issues.push(CheckIssue::error(
                "F2FS_CP_MISSING",
                false,
                format!("cp_blkaddr {}", sb.cp_blkaddr),
                format!("No valid F2FS checkpoint pack found: {e}"),
            ));
            return FsCheckOutcome {
                filesystem: "f2fs".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            };
        }
    };

    for (label, status) in [
        ("CP Pack 1", &cps.pack1_status),
        ("CP Pack 2", &cps.pack2_status),
    ] {
        match status {
            PackStatus::Valid { footer_ok: true, .. } => {}
            PackStatus::Valid { footer_ok: false, .. } => issues.push(CheckIssue::error(
                "F2FS_CP_FOOTER_BAD",
                false,
                label,
                format!("{label} header passed CRC32 but its trailing backup copy failed."),
            )),
            PackStatus::BadChecksum { stored, computed } => issues.push(CheckIssue::error(
                "F2FS_CP_CHECKSUM_BAD",
                false,
                label,
                format!(
                    "{label} failed F2FS CRC32 (stored {stored:#010x}, computed {computed:#010x})."
                ),
            )),
            PackStatus::FooterMismatch {
                header_ver,
                footer_ver,
            } => issues.push(CheckIssue::error(
                "F2FS_CP_FOOTER_MISMATCH",
                false,
                label,
                format!(
                    "{label} header version {header_ver} disagrees with footer version {footer_ver}."
                ),
            )),
            PackStatus::BadBounds => issues.push(CheckIssue::error(
                "F2FS_CP_INVALID",
                false,
                label,
                format!("{label} has out-of-range block count or checksum offset."),
            )),
            PackStatus::Unreadable => issues.push(CheckIssue::error(
                "F2FS_CP_UNREADABLE",
                false,
                label,
                format!("{label} could not be read."),
            )),
        }
    }

    if !cps.current.clean_unmount() {
        issues.push(CheckIssue::warn(
            "F2FS_VOLUME_DIRTY",
            false,
            format!("CP ver {}", cps.current.checkpoint_ver),
            "Latest checkpoint does not carry CP_UMOUNT_FLAG.",
        ));
    }
    if cps.current.has_error_flag() {
        issues.push(CheckIssue::error(
            "F2FS_CP_ERROR_FLAG",
            false,
            format!("CP ver {}", cps.current.checkpoint_ver),
            "Latest checkpoint carries CP_ERROR_FLAG.",
        ));
    }
    if cps.current.needs_fsck() {
        issues.push(CheckIssue::warn(
            "F2FS_CP_FSCK_NEEDED",
            false,
            format!("CP ver {}", cps.current.checkpoint_ver),
            "Latest checkpoint carries CP_FSCK_FLAG.",
        ));
    }

    // Validate root inode NAT resolution.
    let mut tables = SnapshotTables::from_checkpoint(&cps.current);
    let flex_xattr = (sb.feature & F2FS_FEATURE_FLEXIBLE_INLINE_XATTR) != 0;
    match tables.lookup_nat(reader, &sb, sb.root_ino) {
        Some(nat)
            if nat.block_addr >= sb.main_blkaddr && u64::from(nat.block_addr) < sb.block_count =>
        {
            match read_block(reader, nat.block_addr) {
                Ok(raw) => match F2fsInode::parse(&raw, flex_xattr) {
                    Some(root) if root.footer.nid == sb.root_ino && root.is_dir() => {}
                    _ => issues.push(CheckIssue::error(
                        "F2FS_ROOT_INVALID",
                        false,
                        format!("root_ino {} blk {}", sb.root_ino, nat.block_addr),
                        "Root inode block is malformed or not a directory.",
                    )),
                },
                Err(_) => issues.push(CheckIssue::error(
                    "F2FS_ROOT_UNREADABLE",
                    false,
                    format!("root_ino {} blk {}", sb.root_ino, nat.block_addr),
                    "Root inode block could not be read.",
                )),
            }
        }
        _ => issues.push(CheckIssue::error(
            "F2FS_NAT_ROOT_MISSING",
            false,
            format!("root_ino {}", sb.root_ino),
            "NAT does not map root_ino to a valid Main-area block address.",
        )),
    }

    // Check SIT entry counts against `valid_map` popcount (bounded).
    let sit_limit = sb.segment_count_main.min(4096);
    for segno in 0..sit_limit {
        if let Some(sit) = tables.lookup_sit(reader, &sb, segno) {
            let bits = sit.count_valid_bits(sb.blocks_per_seg);
            if sit.valid_blocks != bits {
                issues.push(CheckIssue::error(
                    "F2FS_SIT_COUNT_MISMATCH",
                    false,
                    format!("segment {segno}"),
                    format!(
                        "SIT valid block count ({}) disagrees with valid_map popcount ({bits}).",
                        sit.valid_blocks
                    ),
                ));
            }
        }
    }

    // Cross-check live files against SIT valid_map and SSA reverse map.
    let silent = Progress::monitored(std::sync::Arc::default());
    if let Ok(vol) = Volume::open_with_options(reader, &silent, false) {
        let mut ssa = SsaCache::default();
        let mut checked_nodes = BTreeSet::new();
        let mut checked_data = BTreeSet::new();
        for plan in vol
            .plans
            .iter()
            .filter(|p| p.engine == crate::fs_ext::history::Engine::Live)
        {
            for nr in &plan.node_refs {
                if !checked_nodes.insert(nr.blkaddr) {
                    continue;
                }
                if tables.is_block_valid(reader, &sb, nr.blkaddr) == Some(false) {
                    issues.push(CheckIssue::error(
                        "F2FS_SIT_BITMAP_MISMATCH",
                        false,
                        format!("node {} blk {}", nr.nid, nr.blkaddr),
                        "Live node block is marked invalid in SIT valid_map.",
                    ));
                }
                if let Some((ety, entry)) = ssa.lookup(reader, &sb, nr.blkaddr)
                    && (ety != SUM_TYPE_NODE || entry.nid != nr.nid)
                {
                    issues.push(CheckIssue::error(
                        "F2FS_SSA_MISMATCH",
                        false,
                        format!("node {} blk {}", nr.nid, nr.blkaddr),
                        format!(
                            "SSA reverse entry (type={ety}, nid={}) disagrees with node nid {}.",
                            entry.nid, nr.nid
                        ),
                    ));
                }
            }
            for br in &plan.block_refs {
                if br.blkaddr == NULL_ADDR || br.blkaddr == NEW_ADDR || br.blkaddr == COMPRESS_ADDR
                {
                    continue;
                }
                if !checked_data.insert(br.blkaddr) {
                    continue;
                }
                if tables.is_block_valid(reader, &sb, br.blkaddr) == Some(false) {
                    issues.push(CheckIssue::error(
                        "F2FS_SIT_BITMAP_MISMATCH",
                        false,
                        format!("inode {} blk {}", plan.ino, br.blkaddr),
                        "Live data block is marked invalid in SIT valid_map.",
                    ));
                }
                if let Some((ety, entry)) = ssa.lookup(reader, &sb, br.blkaddr)
                    && (ety != SUM_TYPE_DATA
                        || entry.nid != br.owner_nid
                        || entry.ofs_in_node != br.ofs_in_node)
                {
                    issues.push(CheckIssue::error(
                        "F2FS_SSA_MISMATCH",
                        false,
                        format!("data blk {} ({})", br.blkaddr, plan.path),
                        format!(
                            "SSA reverse entry (type={ety}, nid={}, ofs={}) disagrees with ({}, {}).",
                            entry.nid, entry.ofs_in_node, br.owner_nid, br.ofs_in_node
                        ),
                    ));
                }
            }
        }
    }

    FsCheckOutcome {
        filesystem: "f2fs".into(),
        repair_supported: false,
        issues,
        patches: Vec::new(),
        warnings,
        partition_table: None,
    }
}
