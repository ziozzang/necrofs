//! Btrfs read-only integrity checker (offline repair is honestly refused with `BTRFS_REPAIR_UNSUPPORTED`).
//!
//! Validates:
//! - Primary superblock at 64 KiB and mirrors at 64 MiB and 256 GiB: magic, checksum
//!   (`crc32c`, `xxhash64`, `sha256`; honest notice for `blake2b`), geometry, and generation
//!   agreement across mirrors.
//! - `sys_chunk_array` bootstrap and Chunk Tree node checksums, stripe bounds, incomplete
//!   multi-device stripes, and unsupported RAID5/6/10 profiles.
//! - Root Tree and all reachable subvolume / snapshot FS-tree node checksums, generation bounds,
//!   item bounds, and `EXTENT_DATA` chunk-mapping & bounds checks.

use super::{CheckIssue, FsCheckOutcome};
use crate::{
    fs_btrfs::{
        SharedReader,
        btree::{self, WalkIssue},
        chunk::{ChunkMap, MapResult},
        layout as L,
        superblock::{self, CsumResult},
        volume::FileExtent,
    },
    safety::reader::BlockReader,
};
use std::collections::BTreeSet;

fn push_walk_check_issue(issues: &mut Vec<CheckIssue>, label: &str, issue: WalkIssue) {
    match issue {
        WalkIssue::Unreadable { logical, detail } => issues.push(CheckIssue::error(
            "BTRFS_TREE_UNREADABLE",
            false,
            format!("{label} logical {logical}"),
            format!("Btrfs {label} node at logical offset {logical} could not be read: {detail}"),
        )),
        WalkIssue::BadChecksum { logical } => issues.push(CheckIssue::error(
            "BTRFS_TREE_CHECKSUM_BAD",
            false,
            format!("{label} logical {logical}"),
            format!("Btrfs {label} node at logical offset {logical} failed checksum verification."),
        )),
        WalkIssue::Corrupt { logical, detail } => issues.push(CheckIssue::error(
            "BTRFS_TREE_CORRUPT",
            false,
            format!("{label} logical {logical}"),
            format!("Btrfs {label} node at logical offset {logical} is corrupt: {detail}"),
        )),
        WalkIssue::BadGeneration {
            logical,
            node_gen,
            sb_gen,
        } => issues.push(CheckIssue::warn(
            "BTRFS_TREE_GENERATION_MISMATCH",
            false,
            format!("{label} logical {logical}"),
            format!(
                "Btrfs {label} node generation ({node_gen}) exceeds superblock generation ({sb_gen})."
            ),
        )),
    }
}

/// Check a Btrfs filesystem read-only. Never plans repair patches.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let mut warnings = vec![
        "BTRFS_READONLY_CHECK: Btrfs offline repair is not supported (BTRFS_REPAIR_UNSUPPORTED)."
            .into(),
    ];
    let mut media = SharedReader(reader);
    let media_len = reader.length;

    let copies = superblock::load_all(&mut media);
    if copies.is_empty() {
        return FsCheckOutcome {
            filesystem: "btrfs".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "BTRFS_SB_MISSING",
                false,
                "offset 65536",
                "No valid Btrfs superblock (_BHRfS_M) was found at 64 KiB, 64 MiB, or 256 GiB.",
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }

    for copy in &copies {
        match copy.csum_ok {
            CsumResult::Ok => {}
            CsumResult::Mismatch => issues.push(CheckIssue::error(
                "BTRFS_SB_CHECKSUM_BAD",
                false,
                format!(
                    "{} superblock (byte {})",
                    copy.source_name, copy.physical_addr
                ),
                format!(
                    "Btrfs {} superblock failed {} checksum verification.",
                    copy.source_name, copy.csum_algo
                ),
            )),
            CsumResult::Unsupported(algo) => issues.push(CheckIssue::warn(
                "BTRFS_CSUM_UNSUPPORTED",
                false,
                format!(
                    "{} superblock (byte {})",
                    copy.source_name, copy.physical_addr
                ),
                format!(
                    "Checksum algorithm '{algo}' (csum_type={}) is not verified in this version.",
                    copy.csum_type
                ),
            )),
        }
        if copy.csum_trailing_nonzero {
            issues.push(CheckIssue::warn(
                "BTRFS_SB_CSUM_PADDING",
                false,
                format!(
                    "{} superblock (byte {})",
                    copy.source_name, copy.physical_addr
                ),
                "Unused trailing bytes inside superblock checksum field are non-zero.",
            ));
        }
        if copy.bytenr != copy.physical_addr {
            issues.push(CheckIssue::warn(
                "BTRFS_SB_BYTENR_MISMATCH",
                false,
                format!(
                    "{} superblock (byte {})",
                    copy.source_name, copy.physical_addr
                ),
                format!(
                    "Superblock bytenr field ({}) does not match physical offset ({}).",
                    copy.bytenr, copy.physical_addr
                ),
            ));
        }
    }

    let Some(best) = copies
        .iter()
        .filter(|c| c.csum_acceptable())
        .max_by_key(|c| (c.generation, c.source_name == "primary"))
        .cloned()
    else {
        return FsCheckOutcome {
            filesystem: "btrfs".into(),
            repair_supported: false,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    };

    for copy in &copies {
        if copy.generation != best.generation {
            issues.push(CheckIssue::warn(
                "BTRFS_SB_GENERATION_MISMATCH",
                false,
                format!(
                    "{} superblock (byte {})",
                    copy.source_name, copy.physical_addr
                ),
                format!(
                    "Superblock {} generation ({}) differs from best copy {} ({}).",
                    copy.source_name, copy.generation, best.source_name, best.generation
                ),
            ));
        }
        if copy.fsid != best.fsid {
            issues.push(CheckIssue::error(
                "BTRFS_SB_FSID_MISMATCH",
                false,
                format!(
                    "{} superblock (byte {})",
                    copy.source_name, copy.physical_addr
                ),
                format!(
                    "Superblock {} UUID ({}) differs from {} ({}).",
                    copy.source_name, copy.uuid, best.source_name, best.uuid
                ),
            ));
        }
    }

    if best.num_devices == 1 && best.total_bytes > media_len {
        issues.push(CheckIssue::error(
            "BTRFS_DEVICE_TRUNCATED",
            false,
            "superblock total_bytes",
            format!(
                "Superblock declares total_bytes={} but opened image is only {} bytes.",
                best.total_bytes, media_len
            ),
        ));
    }
    if best.num_devices > 1 {
        issues.push(CheckIssue::warn(
            "BTRFS_MISSING_DEVICE",
            false,
            "superblock num_devices",
            format!(
                "Filesystem spans {} devices; only stripes on devid {} can be checked on this single image.",
                best.num_devices, best.dev_id
            ),
        ));
    }
    if best.incompat_flags & L::INCOMPAT_RAID56 != 0 {
        issues.push(CheckIssue::warn(
            "BTRFS_RAID_UNSUPPORTED",
            false,
            "superblock incompat_flags",
            "Filesystem enables RAID5/6 incompat flag; parity verification is not supported.",
        ));
    }

    // Bootstrap `sys_chunk_array` and load Chunk Tree.
    let (mut chunks, sys_warnings) = ChunkMap::from_sys_chunk_array(&best.sys_chunk_array);
    for w in sys_warnings {
        issues.push(CheckIssue::error(
            "BTRFS_CHUNK_CORRUPT",
            false,
            "sys_chunk_array",
            w,
        ));
    }
    let mut live_logical = BTreeSet::new();
    let mut live_physical = BTreeSet::new();
    let chunk_warnings = chunks.load_chunk_tree(&mut media, &best, &mut live_logical);
    for w in chunk_warnings {
        let code = w
            .split_whitespace()
            .next()
            .unwrap_or("BTRFS_CHUNK_CORRUPT")
            .to_owned();
        if code == "BTRFS_RAID_UNSUPPORTED" {
            issues.push(CheckIssue::warn(code, false, "chunk tree", w));
        } else {
            issues.push(CheckIssue::error(code, false, "chunk tree", w));
        }
    }

    // Validate every chunk's stripe bounds against this device.
    for c in chunks.all_chunks() {
        if matches!(c.profile, "RAID5" | "RAID6" | "RAID10") {
            issues.push(CheckIssue::warn(
                "BTRFS_RAID_UNSUPPORTED",
                false,
                format!("chunk logical {}", c.logical),
                format!("Chunk uses unsupported profile {}.", c.profile),
            ));
        }
        for s in &c.stripes {
            if s.devid != best.dev_id {
                issues.push(CheckIssue::warn(
                    "BTRFS_CHUNK_MISSING_DEVICE",
                    false,
                    format!("chunk logical {}", c.logical),
                    format!(
                        "Chunk stripe references missing devid {} ({}).",
                        s.devid, c.profile
                    ),
                ));
                continue;
            }
            let stripe_span = if c.chunk_type & L::BG_RAID0 != 0 {
                c.length.div_ceil(u64::from(c.num_stripes.max(1)))
            } else {
                c.length
            };
            let end = s.offset.checked_add(stripe_span);
            if end.is_none_or(|e| e > media_len) {
                issues.push(CheckIssue::error(
                    "BTRFS_CHUNK_OUT_OF_RANGE",
                    false,
                    format!("chunk logical {}", c.logical),
                    format!(
                        "Stripe on devid {} at physical offset {} (span {stripe_span}) exceeds image size {media_len}.",
                        s.devid, s.offset
                    ),
                ));
            }
        }
    }

    // Walk Root Tree and collect subvolume/snapshot root addresses.
    let mut subvol_roots: Vec<(u64, u64)> = Vec::new();
    btree::walk_tree(
        &mut media,
        &chunks,
        &best,
        best.root,
        &mut live_logical,
        &mut live_physical,
        |_hdr, items| {
            for item in items {
                if item.key.key_type == L::KEY_ROOT_ITEM {
                    let id = item.key.objectid;
                    if (id == L::FS_TREE_OBJECTID
                        || (L::FIRST_FREE_OBJECTID..=L::LAST_FREE_OBJECTID).contains(&id))
                        && item.data.len() >= L::ROOT_ITEM_V0_SIZE
                        && let Some(bytenr) = L::le64(&item.data, L::ROOT_ITEM_BYTENR)
                    {
                        subvol_roots.push((id, bytenr));
                    }
                }
            }
        },
        |issue| push_walk_check_issue(&mut issues, "root tree", issue),
    );
    subvol_roots.sort_unstable();
    subvol_roots.dedup();

    // Walk each subvolume / snapshot tree, verifying node checksums and EXTENT_DATA mappings.
    for (subvol_id, bytenr) in subvol_roots {
        let label = format!("subvolume {subvol_id}");
        let mut walk_issues = Vec::new();
        btree::walk_tree(
            &mut media,
            &chunks,
            &best,
            bytenr,
            &mut live_logical,
            &mut live_physical,
            |_hdr, items| {
                for item in items {
                    if item.key.key_type != L::KEY_EXTENT_DATA {
                        continue;
                    }
                    let Some(ext) = FileExtent::parse(item.key.offset, &item.data) else {
                        issues.push(CheckIssue::error(
                            "BTRFS_EXTENT_CORRUPT",
                            false,
                            format!("{label} inode {}", item.key.objectid),
                            format!(
                                "Malformed EXTENT_DATA item at logical file offset {}.",
                                item.key.offset
                            ),
                        ));
                        continue;
                    };
                    if ext.extent_type == L::EXTENT_TYPE_INLINE
                        || ext.extent_type == L::EXTENT_TYPE_PREALLOC
                        || ext.disk_bytenr == 0
                    {
                        continue;
                    }
                    let end = ext.disk_bytenr.checked_add(ext.disk_num_bytes);
                    let Some(_end) = end else {
                        issues.push(CheckIssue::error(
                            "BTRFS_EXTENT_OUT_OF_RANGE",
                            false,
                            format!("{label} inode {}", item.key.objectid),
                            "EXTENT_DATA disk_bytenr + disk_num_bytes overflows u64.",
                        ));
                        continue;
                    };
                    match chunks.map_logical(ext.disk_bytenr, best.dev_id, media_len) {
                        MapResult::Mapped { max_len, .. } => {
                            if ext.disk_num_bytes > max_len && best.num_devices == 1 {
                                issues.push(CheckIssue::error(
                                    "BTRFS_EXTENT_OUT_OF_RANGE",
                                    false,
                                    format!("{label} inode {}", item.key.objectid),
                                    format!(
                                        "Extent at logical {} length {} exceeds mapped chunk/device bytes ({max_len}).",
                                        ext.disk_bytenr, ext.disk_num_bytes
                                    ),
                                ));
                            }
                        }
                        MapResult::MissingDevice {
                            profile,
                            needed_devid,
                        } => issues.push(CheckIssue::warn(
                            "BTRFS_CHUNK_MISSING_DEVICE",
                            false,
                            format!("{label} inode {}", item.key.objectid),
                            format!(
                                "Extent at logical {} requires missing devid {needed_devid} ({profile}).",
                                ext.disk_bytenr
                            ),
                        )),
                        MapResult::UnsupportedProfile { profile } => issues.push(CheckIssue::warn(
                            "BTRFS_RAID_UNSUPPORTED",
                            false,
                            format!("{label} inode {}", item.key.objectid),
                            format!(
                                "Extent at logical {} lies in unsupported {profile} chunk.",
                                ext.disk_bytenr
                            ),
                        )),
                        MapResult::Unmapped => issues.push(CheckIssue::error(
                            "BTRFS_EXTENT_UNMAPPED",
                            false,
                            format!("{label} inode {}", item.key.objectid),
                            format!(
                                "Extent at logical {} is not mapped by the Chunk Tree.",
                                ext.disk_bytenr
                            ),
                        )),
                    }
                }
            },
            |issue| walk_issues.push(issue),
        );
        for issue in walk_issues {
            push_walk_check_issue(&mut issues, &label, issue);
        }
    }

    if let CsumResult::Unsupported(algo) = best.csum_ok {
        warnings.push(format!(
            "BTRFS_CSUM_UNSUPPORTED checksum algorithm '{algo}' is not verified in this version."
        ));
    }

    FsCheckOutcome {
        filesystem: "btrfs".into(),
        repair_supported: false,
        issues,
        patches: Vec::new(),
        warnings,
        partition_table: None,
    }
}
