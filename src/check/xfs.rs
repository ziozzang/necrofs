//! XFS read-only integrity checker (`repair` is honestly refused with `XFS_REPAIR_UNSUPPORTED`).
//!
//! Validates:
//! - Primary superblock (`XFSB`), geometry, and v5 CRC32C checksum.
//! - Backup superblocks across allocation groups (`agblocks`) against the primary copy.
//! - `AGF` (`XAGF`) and `AGI` (`XAGI`) headers, `seqno`/`length`, UUID, and v5 CRC32C checksums.
//! - Free-space (`ABTB`/`AB3B`, `ABTC`/`AB3C`) and inode (`IABT`/`IAB3`, `FIBT`/`FIB3`) B+trees.
//! - Allocated inodes (`IN` v2/v3) CRC32C, `di_ino` match, extent bounds, and `BMAP`/`BMA3` nodes.
//! - Directory linkage starting at `sb_rootino`, dir block v5 CRC32C, and xattr leaf CRC32C.

use super::{CheckIssue, FsCheckOutcome};
use crate::fs_xfs::{
    Media, Superblock,
    ag::{self, Agf, Agi},
    dir,
    inode::{Inode, extent_in_bounds},
    layout as L, verify_crc32c,
};
use crate::safety::reader::BlockReader;
use std::collections::{BTreeSet, VecDeque};

struct ReaderMedia<'a>(&'a BlockReader);

impl Media for ReaderMedia<'_> {
    fn len(&self) -> u64 {
        self.0.length
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> crate::error::Result<()> {
        self.0.read_shared(at, out)
    }
    fn impaired(&self) -> bool {
        self.0.impaired()
    }
}

/// Check an XFS filesystem read-only. Never plans repair patches.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let warnings = vec![
        "XFS_READONLY_CHECK: XFS offline repair is not supported (XFS_REPAIR_UNSUPPORTED).".into(),
    ];
    let mut media = ReaderMedia(reader);

    let mut sb_warnings = Vec::new();
    let sb = match Superblock::read_primary(&mut media, &mut sb_warnings) {
        Ok(sb) => sb,
        Err(e) => {
            issues.push(CheckIssue::error(
                "XFS_SB_INVALID",
                false,
                "offset 0 (XFSB)",
                format!("Primary XFS superblock failed validation: {e}"),
            ));
            return FsCheckOutcome {
                filesystem: "xfs".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            };
        }
    };

    if sb.crc_ok == Some(false) {
        issues.push(CheckIssue::error(
            "XFS_SB_CHECKSUM_BAD",
            false,
            "AG 0 sector 0 (XFSB)",
            "Primary XFS v5 superblock failed CRC32C checksum verification.",
        ));
    }
    if sb.needs_repair() {
        issues.push(CheckIssue::warn(
            "XFS_NEEDSREPAIR",
            false,
            "AG 0 sector 0 (XFSB)",
            "XFS v5 superblock has the NEEDSREPAIR incompat flag set.",
        ));
    }

    // 1) Compare backup superblocks in each AG against the primary superblock.
    for agno in 1..sb.agcount {
        let loc = format!("AG {agno} sector 0 (backup XFSB)");
        match sb.read_backup(&mut media, agno) {
            Ok(backup) => {
                if backup.crc_ok == Some(false) {
                    issues.push(CheckIssue::error(
                        "XFS_BACKUP_SB_CHECKSUM_BAD",
                        false,
                        &loc,
                        format!("AG {agno} backup superblock failed v5 CRC32C verification."),
                    ));
                }
                if !sb.matches_geometry(&backup) {
                    issues.push(CheckIssue::error(
                        "XFS_BACKUP_SB_MISMATCH",
                        false,
                        &loc,
                        format!("AG {agno} backup superblock disagrees with primary superblock geometry or UUID."),
                    ));
                }
            }
            Err(e) => {
                issues.push(CheckIssue::error(
                    "XFS_BACKUP_SB_INVALID",
                    false,
                    &loc,
                    format!("AG {agno} backup superblock could not be parsed: {e}"),
                ));
            }
        }
    }

    // 2) Check AGF, AGI, free-space B+trees, inode B+trees, and allocated inodes.
    let mut checked_inos = BTreeSet::new();
    for agno in 0..sb.agcount {
        let expected_len = sb.ag_len_blocks(agno).unwrap_or(0);
        // AGF
        match Agf::read(&mut media, &sb, agno) {
            Ok(agf) => {
                let loc = format!("AG {agno} sector 1 (XAGF)");
                if agf.crc_ok == Some(false) {
                    issues.push(CheckIssue::error(
                        "XFS_AGF_CHECKSUM_BAD",
                        false,
                        &loc,
                        format!("AG {agno} AGF failed v5 CRC32C verification."),
                    ));
                }
                if !agf.uuid_ok {
                    issues.push(CheckIssue::error(
                        "XFS_AGF_UUID_MISMATCH",
                        false,
                        &loc,
                        format!("AG {agno} AGF UUID does not match superblock UUID."),
                    ));
                }
                if agf.seqno != agno || agf.length != expected_len {
                    issues.push(CheckIssue::error(
                        "XFS_AGF_GEOMETRY_MISMATCH",
                        false,
                        &loc,
                        format!(
                            "AG {agno} AGF seqno/length ({}/{}) disagrees with expected ({agno}/{expected_len}).",
                            agf.seqno, agf.length
                        ),
                    ));
                }
                let (_, bno_issues) =
                    ag::walk_alloc_btree(&mut media, &sb, agno, agf.bno_root, agf.bno_level, false);
                for bi in bno_issues {
                    issues.push(CheckIssue::error(
                        bi.code,
                        false,
                        format!("AG {} block {}", bi.agno, bi.agbno),
                        bi.detail,
                    ));
                }
                let (_, cnt_issues) =
                    ag::walk_alloc_btree(&mut media, &sb, agno, agf.cnt_root, agf.cnt_level, true);
                for bi in cnt_issues {
                    issues.push(CheckIssue::error(
                        bi.code,
                        false,
                        format!("AG {} block {}", bi.agno, bi.agbno),
                        bi.detail,
                    ));
                }
            }
            Err(e) => {
                issues.push(CheckIssue::error(
                    "XFS_AGF_INVALID",
                    false,
                    format!("AG {agno} sector 1 (XAGF)"),
                    format!("AG {agno} AGF header invalid or unreadable: {e}"),
                ));
            }
        }

        // AGI
        match Agi::read(&mut media, &sb, agno) {
            Ok(agi) => {
                let loc = format!("AG {agno} sector 2 (XAGI)");
                if agi.crc_ok == Some(false) {
                    issues.push(CheckIssue::error(
                        "XFS_AGI_CHECKSUM_BAD",
                        false,
                        &loc,
                        format!("AG {agno} AGI failed v5 CRC32C verification."),
                    ));
                }
                if !agi.uuid_ok {
                    issues.push(CheckIssue::error(
                        "XFS_AGI_UUID_MISMATCH",
                        false,
                        &loc,
                        format!("AG {agno} AGI UUID does not match superblock UUID."),
                    ));
                }
                if agi.seqno != agno || agi.length != expected_len {
                    issues.push(CheckIssue::error(
                        "XFS_AGI_GEOMETRY_MISMATCH",
                        false,
                        &loc,
                        format!(
                            "AG {agno} AGI seqno/length ({}/{}) disagrees with expected ({agno}/{expected_len}).",
                            agi.seqno, agi.length
                        ),
                    ));
                }
                let (chunks, ino_issues) =
                    ag::walk_inobt(&mut media, &sb, agno, agi.root, agi.level, false);
                for bi in ino_issues {
                    issues.push(CheckIssue::error(
                        bi.code,
                        false,
                        format!("AG {} block {}", bi.agno, bi.agbno),
                        bi.detail,
                    ));
                }
                if sb.is_v5() && agi.free_root != L::NULL_AGBLOCK && agi.free_level > 0 {
                    let (_, finobt_issues) =
                        ag::walk_inobt(&mut media, &sb, agno, agi.free_root, agi.free_level, true);
                    for bi in finobt_issues {
                        issues.push(CheckIssue::error(
                            bi.code,
                            false,
                            format!("AG {} block {}", bi.agno, bi.agbno),
                            bi.detail,
                        ));
                    }
                }
                for chunk in chunks {
                    for slot in 0..64u8 {
                        if chunk.is_hole(slot) || chunk.is_free(slot) {
                            continue;
                        }
                        let Some(agino) = chunk.startino.checked_add(u32::from(slot)) else {
                            continue;
                        };
                        let Some(ino) = sb.make_ino(chunk.agno, agino) else {
                            continue;
                        };
                        if !checked_inos.insert(ino) || checked_inos.len() > L::MAX_UNLINKED_SCAN {
                            continue;
                        }
                        check_inode(&mut media, &sb, ino, &mut issues);
                    }
                }
            }
            Err(e) => {
                issues.push(CheckIssue::error(
                    "XFS_AGI_INVALID",
                    false,
                    format!("AG {agno} sector 2 (XAGI)"),
                    format!("AG {agno} AGI header invalid or unreadable: {e}"),
                ));
            }
        }
    }

    // 3) Check directory linkage from `sb_rootino`.
    check_directories(&mut media, &sb, &mut issues);

    // 4) Check primary superblock CRC sanity via raw buffer check when needed.
    if sb.is_v5() {
        let mut raw_sb = vec![0u8; usize::from(sb.sectsize)];
        if media.read(0, &mut raw_sb).is_ok()
            && !verify_crc32c(&raw_sb, L::SB_CRC)
            && !issues.iter().any(|i| i.code == "XFS_SB_CHECKSUM_BAD")
        {
            issues.push(CheckIssue::error(
                "XFS_SB_CHECKSUM_BAD",
                false,
                "AG 0 sector 0 (XFSB)",
                "Primary XFS v5 superblock failed CRC32C checksum verification.",
            ));
        }
    }

    FsCheckOutcome {
        filesystem: "xfs".into(),
        repair_supported: false,
        issues,
        patches: Vec::new(),
        warnings,
        partition_table: None,
    }
}

fn check_inode(
    media: &mut ReaderMedia<'_>,
    sb: &Superblock,
    ino: u64,
    issues: &mut Vec<CheckIssue>,
) {
    let loc = format!("inode {ino}");
    let inode = match Inode::read(media, sb, ino) {
        Ok(i) => i,
        Err(e) => {
            issues.push(CheckIssue::error(
                "XFS_INODE_INVALID",
                false,
                &loc,
                format!("Allocated inode {ino} could not be parsed: {e}"),
            ));
            return;
        }
    };
    if inode.crc_ok == Some(false) {
        issues.push(CheckIssue::error(
            "XFS_INODE_CHECKSUM_BAD",
            false,
            &loc,
            format!("Inode {ino} failed v5 CRC32C verification."),
        ));
    }
    if !inode.uuid_ok {
        issues.push(CheckIssue::error(
            "XFS_INODE_UUID_MISMATCH",
            false,
            &loc,
            format!("Inode {ino} UUID does not match superblock UUID."),
        ));
    }
    if let Some(self_ino) = inode.self_ino
        && self_ino != ino
    {
        issues.push(CheckIssue::error(
            "XFS_INODE_NUMBER_MISMATCH",
            false,
            &loc,
            format!("Inode {ino} self-number field di_ino ({self_ino}) disagrees."),
        ));
    }
    if inode.format == L::DINODE_FMT_EXTENTS || inode.format == L::DINODE_FMT_BTREE {
        match inode.data_extents(media, sb) {
            Ok((exts, ext_issues)) => {
                for ei in ext_issues {
                    issues.push(CheckIssue::error("XFS_EXTENT_INVALID", false, &loc, ei));
                }
                let mut prev_end = 0u64;
                for ext in exts {
                    if !extent_in_bounds(sb, ext) {
                        issues.push(CheckIssue::error(
                            "XFS_EXTENT_OOB",
                            false,
                            &loc,
                            format!(
                                "Extent startblock={} count={} lies outside filesystem bounds.",
                                ext.startblock, ext.blockcount
                            ),
                        ));
                    }
                    if ext.startoff < prev_end {
                        issues.push(CheckIssue::error(
                            "XFS_EXTENT_OVERLAP",
                            false,
                            &loc,
                            format!(
                                "Overlapping logical extents at block {} (previous end {prev_end}).",
                                ext.startoff
                            ),
                        ));
                    }
                    prev_end = prev_end.max(ext.startoff.saturating_add(ext.blockcount));
                }
            }
            Err(e) => {
                issues.push(CheckIssue::error(
                    "XFS_EXTENT_INVALID",
                    false,
                    &loc,
                    format!("Failed to decode extents for inode {ino}: {e}"),
                ));
            }
        }
    }
    let (_, xa_issues) = inode.xattrs(media, sb);
    for xi in xa_issues {
        issues.push(CheckIssue::error("XFS_XATTR_INVALID", false, &loc, xi));
    }
}

fn check_directories(media: &mut ReaderMedia<'_>, sb: &Superblock, issues: &mut Vec<CheckIssue>) {
    if sb.rootino == 0 {
        issues.push(CheckIssue::error(
            "XFS_ROOTINO_INVALID",
            false,
            "sb_rootino",
            "Superblock root inode number is 0.",
        ));
        return;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((sb.rootino, "/".to_owned()));
    while let Some((dir_ino, dir_path)) = queue.pop_front() {
        if !visited.insert(dir_ino) || visited.len() > L::MAX_DIR_ENTRIES {
            continue;
        }
        let dir_inode = match Inode::read(media, sb, dir_ino) {
            Ok(i) => i,
            Err(e) => {
                issues.push(CheckIssue::error(
                    "XFS_DIR_INODE_INVALID",
                    false,
                    format!("dir {dir_path} (inode {dir_ino})"),
                    format!("Directory inode could not be read: {e}"),
                ));
                continue;
            }
        };
        if !dir_inode.is_dir() {
            issues.push(CheckIssue::error(
                "XFS_DIR_NOT_DIRECTORY",
                false,
                format!("dir {dir_path} (inode {dir_ino})"),
                format!("Expected directory mode, found {:#o}.", dir_inode.mode),
            ));
            continue;
        }
        let (entries, dir_issues) = dir::read_dir(media, sb, &dir_inode);
        for di in dir_issues {
            let code = if di.contains("CRC32C") {
                "XFS_DIR_CHECKSUM_BAD"
            } else {
                "XFS_DIR_CORRUPT"
            };
            issues.push(CheckIssue::error(
                code,
                false,
                format!("dir {dir_path} (inode {dir_ino})"),
                di,
            ));
        }
        for e in entries {
            let child_path = if dir_path == "/" {
                format!("/{}", e.name)
            } else {
                format!("{dir_path}/{}", e.name)
            };
            match Inode::read(media, sb, e.ino) {
                Ok(child) => {
                    if child.mode == 0 || child.nlink == 0 {
                        issues.push(CheckIssue::error(
                            "XFS_DIR_DANGLING_LINK",
                            false,
                            format!("{child_path} (inode {})", e.ino),
                            format!(
                                "Directory entry references unlinked inode {} (mode={:#o}, nlink={}).",
                                e.ino, child.mode, child.nlink
                            ),
                        ));
                    } else if child.is_dir() {
                        queue.push_back((e.ino, child_path));
                    }
                }
                Err(err) => {
                    issues.push(CheckIssue::error(
                        "XFS_DIR_BAD_INODE_REF",
                        false,
                        format!("{child_path} (inode {})", e.ino),
                        format!("Directory entry references unreadable/invalid inode: {err}"),
                    ));
                }
            }
        }
    }
}
