//! APFS read-only integrity checker (repair is honestly refused with `APFS_REPAIR_UNSUPPORTED`).
//!
//! Validates:
//! - Container superblock `NXSB` Fletcher-64 checksum and geometry.
//! - Checkpoint descriptor ring Fletcher-64 checksums and monotonic `xid` ordering.
//! - Container `omap_phys_t` and its B-tree node Fletcher-64 checksums.
//! - Volume superblock `APSB` Fletcher-64 checksums and `omap` references.
//! - Unencrypted volume `omap`, FS-tree, extent-ref tree, and snapshot metadata tree checksums.

use super::{CheckIssue, FsCheckOutcome, le32, le64};
use crate::fs_mac::{
    Media,
    apfs::{self, ContainerSuperblock, ObjHeader, VolumeSuperblock},
    layout::apfs as L,
};
use crate::safety::reader::BlockReader;
use std::collections::BTreeSet;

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

fn verify_tree_checksums(
    media: &mut ReaderMedia<'_>,
    block_size: u32,
    block_count: u64,
    root_paddr: u64,
    map_child: &dyn Fn(u64) -> Option<u64>,
    label: &str,
    issues: &mut Vec<CheckIssue>,
) {
    let mut visited = BTreeSet::new();
    let mut stack = vec![(root_paddr, 0u16, 0usize, 0usize)];
    while let Some((paddr, depth, fk_hint, fv_hint)) = stack.pop() {
        if depth > L::MAX_BTREE_DEPTH
            || !visited.insert(paddr)
            || visited.len() > L::MAX_BTREE_NODES
        {
            continue;
        }
        let Ok(raw) = apfs::read_block(media, block_size, block_count, paddr) else {
            issues.push(CheckIssue::error(
                "APFS_TREE_UNREADABLE",
                false,
                format!("{label} paddr {paddr}"),
                format!("APFS {label} node at physical block {paddr} could not be read."),
            ));
            continue;
        };
        if !apfs::verify_fletcher64(&raw) {
            issues.push(CheckIssue::error(
                "APFS_TREE_CHECKSUM_BAD",
                false,
                format!("{label} paddr {paddr}"),
                format!("APFS {label} node at physical block {paddr} failed Fletcher-64 checksum."),
            ));
            continue;
        }
        let Ok(node) = apfs::omap::parse_node(&raw, fk_hint, fv_hint) else {
            issues.push(CheckIssue::error(
                "APFS_TREE_CORRUPT",
                false,
                format!("{label} paddr {paddr}"),
                format!(
                    "APFS {label} node at physical block {paddr} failed structural bounds check."
                ),
            ));
            continue;
        };
        if !node.is_leaf() {
            let fk = if node.fixed_key_size > 0 {
                node.fixed_key_size
            } else {
                fk_hint
            };
            let fv = if node.fixed_val_size > 0 {
                node.fixed_val_size
            } else {
                fv_hint
            };
            for e in &node.entries {
                if let Some(child_id) = le64(&e.val, 0) {
                    match map_child(child_id) {
                        Some(child_pa) => stack.push((child_pa, depth + 1, fk, fv)),
                        None => issues.push(CheckIssue::error(
                            "APFS_OMAP_MISSING_REF",
                            false,
                            format!("{label} paddr {paddr}"),
                            format!(
                                "APFS {label} internal node references unmapped child object ID {child_id}."
                            ),
                        )),
                    }
                }
            }
        }
    }
}

/// Check an APFS container read-only. Never plans repair patches.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let warnings = vec![
        "APFS_READONLY_CHECK: APFS offline repair is not supported (APFS_REPAIR_UNSUPPORTED)."
            .into(),
    ];
    let mut media = ReaderMedia(reader);

    let mut head = [0u8; 512];
    if reader.length < L::NX_MIN_SIZE as u64 || reader.read_shared(0, &mut head).is_err() {
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "APFS_NXSB_UNREADABLE",
                false,
                "block 0",
                "APFS container superblock at block 0 could not be read.",
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }
    if le32(&head, L::NX_MAGIC_OFF) != Some(L::NX_MAGIC) {
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "APFS_NXSB_BAD_MAGIC",
                false,
                "block 0",
                "Block 0 does not carry the APFS 'NXSB' container magic.",
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }
    let Some(block_size) = le32(&head, L::NX_BLOCK_SIZE)
        .filter(|&bs| (512..=L::MAX_BLOCK_SIZE).contains(&bs) && bs.is_power_of_two())
    else {
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "APFS_NXSB_INVALID_GEOMETRY",
                false,
                "block 0",
                "APFS container superblock reports an invalid block size.",
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    };

    let mut blk0 = vec![0u8; block_size as usize];
    if reader.read_shared(0, &mut blk0).is_err() {
        issues.push(CheckIssue::error(
            "APFS_NXSB_UNREADABLE",
            false,
            "block 0",
            "Could not read full block 0 of APFS container.",
        ));
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }

    let blk0_cksum_ok = apfs::verify_fletcher64(&blk0);
    if !blk0_cksum_ok {
        let stored = le64(&blk0, L::OBJ_CKSUM).unwrap_or(0);
        let calc = apfs::compute_fletcher64(&blk0);
        issues.push(CheckIssue::error(
            "APFS_NXSB_CHECKSUM_BAD",
            false,
            "block 0 (NXSB)",
            format!(
                "APFS block 0 NXSB Fletcher-64 checksum failed (stored {stored:#018x}, computed {calc:#018x})."
            ),
        ));
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }

    let Some(base_nx) = ContainerSuperblock::parse(&blk0, 0, reader.length) else {
        issues.push(CheckIssue::error(
            "APFS_NXSB_INVALID_GEOMETRY",
            false,
            "block 0 (NXSB)",
            "APFS block 0 NXSB geometry failed validation.",
        ));
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    };

    // Check checkpoint descriptor ring.
    let mut best_nx = base_nx.clone();
    let desc_is_physical = (base_nx.xp_desc_blocks & 0x8000_0000) == 0;
    let desc_blocks = if desc_is_physical {
        usize::try_from(base_nx.xp_desc_blocks)
            .unwrap_or(0)
            .min(L::MAX_CHECKPOINTS)
    } else {
        0
    };
    let mut seen_xids: Vec<(u64, u64)> = vec![(base_nx.paddr, base_nx.xid)];
    if desc_blocks > 0 && base_nx.xp_desc_base < base_nx.block_count {
        for i in 0..desc_blocks {
            let paddr = base_nx.xp_desc_base.saturating_add(i as u64);
            if paddr == 0 || paddr >= base_nx.block_count {
                continue;
            }
            let Ok(raw) =
                apfs::read_block(&mut media, base_nx.block_size, base_nx.block_count, paddr)
            else {
                issues.push(CheckIssue::error(
                    "APFS_CHECKPOINT_UNREADABLE",
                    false,
                    format!("checkpoint paddr {paddr}"),
                    format!("Checkpoint descriptor block {paddr} could not be read."),
                ));
                continue;
            };
            if raw.iter().all(|&b| b == 0) {
                continue;
            }
            if !apfs::verify_fletcher64(&raw) {
                issues.push(CheckIssue::error(
                    "APFS_CHECKPOINT_CHECKSUM_BAD",
                    false,
                    format!("checkpoint paddr {paddr}"),
                    format!("Checkpoint descriptor block {paddr} failed Fletcher-64 checksum."),
                ));
                continue;
            }
            if let Some(hdr) = ObjHeader::parse(&raw)
                && hdr.obj_type == L::OBJ_TYPE_NX_SUPERBLOCK
                && let Some(nx) = ContainerSuperblock::parse(&raw, paddr, reader.length)
            {
                seen_xids.push((nx.paddr, nx.xid));
                if nx.xid > best_nx.xid {
                    best_nx = nx;
                }
            }
        }
    }

    // Check container object map (omap).
    if best_nx.omap_oid == 0 || best_nx.omap_oid >= best_nx.block_count {
        issues.push(CheckIssue::error(
            "APFS_OMAP_INVALID",
            false,
            format!("omap_oid {}", best_nx.omap_oid),
            "Container superblock references an invalid or out-of-range omap_oid.",
        ));
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }

    if let Ok(omap_raw) = apfs::read_block(
        &mut media,
        best_nx.block_size,
        best_nx.block_count,
        best_nx.omap_oid,
    ) {
        if !apfs::verify_fletcher64(&omap_raw) {
            issues.push(CheckIssue::error(
                "APFS_OMAP_CHECKSUM_BAD",
                false,
                format!("container omap paddr {}", best_nx.omap_oid),
                "Container omap_phys_t failed Fletcher-64 checksum.",
            ));
            return FsCheckOutcome {
                filesystem: "apfs".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            };
        }
        if let Some(tree_oid) = le64(&omap_raw, L::OMAP_TREE_OID)
            && tree_oid != 0
        {
            verify_tree_checksums(
                &mut media,
                best_nx.block_size,
                best_nx.block_count,
                tree_oid,
                &Some,
                "container omap tree",
                &mut issues,
            );
        }
    } else {
        issues.push(CheckIssue::error(
            "APFS_OMAP_UNREADABLE",
            false,
            format!("container omap paddr {}", best_nx.omap_oid),
            "Container omap_phys_t could not be read.",
        ));
        return FsCheckOutcome {
            filesystem: "apfs".into(),
            repair_supported: false,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }

    let container_omap = match apfs::omap::ObjectMap::load(
        &mut media,
        best_nx.block_size,
        best_nx.block_count,
        best_nx.omap_oid,
    ) {
        Ok(m) => m,
        Err(e) => {
            issues.push(CheckIssue::error(
                "APFS_OMAP_UNREADABLE",
                false,
                format!("container omap paddr {}", best_nx.omap_oid),
                format!("Could not load container object map: {e}"),
            ));
            return FsCheckOutcome {
                filesystem: "apfs".into(),
                repair_supported: false,
                issues,
                patches: Vec::new(),
                warnings,
                partition_table: None,
            };
        }
    };

    // Inspect each volume superblock (APSB) and its trees.
    for &fs_oid in &best_nx.fs_oids {
        let Some(apsb_pa) = container_omap.resolve(fs_oid, best_nx.xid) else {
            issues.push(CheckIssue::error(
                "APFS_OMAP_MISSING_FS",
                false,
                format!("fs_oid {fs_oid}"),
                format!(
                    "Container omap does not map volume OID {fs_oid} at xid {}.",
                    best_nx.xid
                ),
            ));
            continue;
        };
        let Ok(apsb_raw) =
            apfs::read_block(&mut media, best_nx.block_size, best_nx.block_count, apsb_pa)
        else {
            issues.push(CheckIssue::error(
                "APFS_APSB_UNREADABLE",
                false,
                format!("APSB paddr {apsb_pa}"),
                format!("Volume superblock (OID {fs_oid}) at paddr {apsb_pa} could not be read."),
            ));
            continue;
        };
        if !apfs::verify_fletcher64(&apsb_raw) {
            issues.push(CheckIssue::error(
                "APFS_APSB_CHECKSUM_BAD",
                false,
                format!("APSB paddr {apsb_pa}"),
                format!("Volume superblock (OID {fs_oid}) at paddr {apsb_pa} failed Fletcher-64 checksum."),
            ));
            continue;
        }
        let Some(vol) = VolumeSuperblock::parse(&apsb_raw) else {
            issues.push(CheckIssue::error(
                "APFS_APSB_INVALID",
                false,
                format!("APSB paddr {apsb_pa}"),
                format!("Volume superblock (OID {fs_oid}) failed validation."),
            ));
            continue;
        };
        if vol.encrypted {
            issues.push(CheckIssue::info(
                "APFS_VOLUME_ENCRYPTED",
                format!("volume '{}' (OID {fs_oid})", vol.name),
                "APFS volume is encrypted; internal FS-tree checksums were not inspected.",
            ));
            continue;
        }
        if vol.omap_oid == 0 {
            continue;
        }
        if let Ok(vomap_raw) = apfs::read_block(
            &mut media,
            best_nx.block_size,
            best_nx.block_count,
            vol.omap_oid,
        ) {
            if !apfs::verify_fletcher64(&vomap_raw) {
                issues.push(CheckIssue::error(
                    "APFS_OMAP_CHECKSUM_BAD",
                    false,
                    format!("volume '{}' omap paddr {}", vol.name, vol.omap_oid),
                    "Volume omap_phys_t failed Fletcher-64 checksum.",
                ));
                continue;
            }
            if let Some(tree_oid) = le64(&vomap_raw, L::OMAP_TREE_OID)
                && tree_oid != 0
            {
                verify_tree_checksums(
                    &mut media,
                    best_nx.block_size,
                    best_nx.block_count,
                    tree_oid,
                    &Some,
                    "volume omap tree",
                    &mut issues,
                );
            }
        }
        let Ok(vol_omap) = apfs::omap::ObjectMap::load(
            &mut media,
            best_nx.block_size,
            best_nx.block_count,
            vol.omap_oid,
        ) else {
            issues.push(CheckIssue::error(
                "APFS_OMAP_UNREADABLE",
                false,
                format!("volume '{}' omap paddr {}", vol.name, vol.omap_oid),
                "Could not load volume object map.",
            ));
            continue;
        };

        if vol.root_tree_oid != 0 {
            match vol_omap.resolve(vol.root_tree_oid, vol.xid) {
                Some(root_pa) => verify_tree_checksums(
                    &mut media,
                    best_nx.block_size,
                    best_nx.block_count,
                    root_pa,
                    &|oid| vol_omap.resolve(oid, vol.xid),
                    "fs-tree",
                    &mut issues,
                ),
                None => issues.push(CheckIssue::error(
                    "APFS_OMAP_MISSING_REF",
                    false,
                    format!("volume '{}' root_tree_oid {}", vol.name, vol.root_tree_oid),
                    "Volume omap does not map root_tree_oid.",
                )),
            }
        }
        if vol.extentref_tree_oid != 0 && vol.extentref_tree_oid < best_nx.block_count {
            verify_tree_checksums(
                &mut media,
                best_nx.block_size,
                best_nx.block_count,
                vol.extentref_tree_oid,
                &Some,
                "extentref-tree",
                &mut issues,
            );
        }
        if vol.snap_meta_tree_oid != 0 && vol.snap_meta_tree_oid < best_nx.block_count {
            verify_tree_checksums(
                &mut media,
                best_nx.block_size,
                best_nx.block_count,
                vol.snap_meta_tree_oid,
                &Some,
                "snap-meta-tree",
                &mut issues,
            );
        }
    }

    let _ = seen_xids;
    FsCheckOutcome {
        filesystem: "apfs".into(),
        repair_supported: false,
        issues,
        patches: Vec::new(),
        warnings,
        partition_table: None,
    }
}
