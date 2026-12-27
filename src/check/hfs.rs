//! HFS+ and HFSX integrity checker and selective safe offline repair (Apple TN1150).
//!
//! Checks:
//! - Primary vs Alternate Volume Header match (handles HFS wrapper offset too).
//! - Volume clean-unmount flag (`ATTR_UNMOUNTED`) and journal checksum / dirty flag.
//! - Catalog & Extents Overflow B-tree header, leaf linkage (`fLink`/`bLink`), cycle checks,
//!   and key ordering.
//! - Allocation File MSB-first bitmap vs all live & system forks (volume headers, journal,
//!   allocation/extents/catalog/attributes/startup files, live data & resource forks).
//! - `freeBlocks` count accuracy.
//!
//! Safe repairs (when clean & non-cross-linked):
//! - Restore damaged Primary↔Alternate Volume Header.
//! - Reclaim orphan Allocation File bitmap bits (MSB-first).
//! - Update `freeBlocks` in both Primary and Alternate Volume Headers.

use super::{CheckIssue, FsCheckOutcome, RepairPatch, be16, be32, be64};
use crate::fs_mac::{
    Media,
    hfs::{
        ForkData, VolumeHeader,
        btree::{self, ForkReader},
        catalog, journal,
    },
    layout::hfs as L,
};
use crate::safety::reader::BlockReader;
use std::collections::{BTreeSet, HashMap};

const VH_STARTUP_FILE: usize = 0x1B0;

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

fn put_be32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn msb_test(bm: &[u8], blk: u32) -> bool {
    let idx = (blk / 8) as usize;
    let bit = 1u8 << (7 - (blk % 8));
    bm.get(idx).is_some_and(|b| b & bit != 0)
}

fn msb_clear(bm: &mut [u8], blk: u32) {
    let idx = (blk / 8) as usize;
    let bit = 1u8 << (7 - (blk % 8));
    if let Some(byte) = bm.get_mut(idx) {
        *byte &= !bit;
    }
}

fn check_btree_links_and_order(
    media: &mut ReaderMedia<'_>,
    vh: &VolumeHeader,
    fork: &ForkReader,
    is_catalog: bool,
    binary_compare: bool,
    name: &str,
    issues: &mut Vec<CheckIssue>,
) -> bool {
    let hdr = match btree::read_header(fork, media, vh) {
        Ok(h) => h,
        Err(e) => {
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                name.to_string(),
                format!("HFS+ {name} B-tree header validation failed: {e}"),
            ));
            return false;
        }
    };
    if hdr.root_node == 0 && hdr.first_leaf_node == 0 {
        return true;
    }
    let nsize = u64::from(hdr.node_size);
    let mut current = hdr.first_leaf_node;
    if current == 0 || current >= hdr.total_nodes {
        issues.push(CheckIssue::error(
            "HFS_BTREE_CORRUPT",
            false,
            name.to_string(),
            format!(
                "HFS+ {name} B-tree firstLeafNode {current} is out of bounds (total {}).",
                hdr.total_nodes
            ),
        ));
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut prev_leaf: u32 = 0;
    let mut prev_key: Option<Vec<u8>> = None;
    while current != 0 {
        if current >= hdr.total_nodes
            || !visited.insert(current)
            || visited.len() > L::MAX_BTREE_NODES
        {
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                format!("{name} node {current}"),
                format!(
                    "HFS+ {name} B-tree leaf fLink is cyclic or out of bounds at node {current}."
                ),
            ));
            return false;
        }
        let off = u64::from(current).saturating_mul(nsize);
        let Ok(raw) = fork.read_at(media, vh, off, usize::from(hdr.node_size)) else {
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                format!("{name} node {current}"),
                format!("HFS+ {name} B-tree leaf node {current} could not be read."),
            ));
            return false;
        };
        let Ok(node) = btree::parse_node(&raw) else {
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                format!("{name} node {current}"),
                format!("HFS+ {name} B-tree leaf node {current} failed record offset validation."),
            ));
            return false;
        };
        if node.kind != L::BT_KIND_LEAF {
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                format!("{name} node {current}"),
                format!(
                    "HFS+ {name} B-tree leaf chain hit non-leaf node kind {}.",
                    node.kind
                ),
            ));
            return false;
        }
        if prev_leaf != 0 && node.blink != prev_leaf {
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                format!("{name} node {current}"),
                format!("HFS+ {name} B-tree node {current} bLink {} does not match previous leaf {prev_leaf}.", node.blink),
            ));
            return false;
        }
        for rec in &node.records {
            if let Some(ref pk) = prev_key {
                let ord = if is_catalog {
                    compare_catalog_keys(pk, rec, binary_compare)
                } else {
                    compare_extent_keys(pk, rec)
                };
                if ord == Some(std::cmp::Ordering::Greater) {
                    issues.push(CheckIssue::error(
                        "HFS_BTREE_CORRUPT",
                        false,
                        format!("{name} node {current}"),
                        format!(
                            "HFS+ {name} B-tree leaf node {current} contains out-of-order keys."
                        ),
                    ));
                    return false;
                }
            }
            prev_key = Some(rec.clone());
        }
        prev_leaf = current;
        current = node.flink;
    }
    true
}

fn compare_catalog_keys(a: &[u8], b: &[u8], binary: bool) -> Option<std::cmp::Ordering> {
    let ap = be32(a, 2)?;
    let bp = be32(b, 2)?;
    if ap != bp {
        return Some(ap.cmp(&bp));
    }
    let al = usize::from(be16(a, 6)?);
    let bl = usize::from(be16(b, 6)?);
    let (_, au) = btree::decode_utf16be(a.get(8..8 + al.checked_mul(2)?)?);
    let (_, bu) = btree::decode_utf16be(b.get(8..8 + bl.checked_mul(2)?)?);
    Some(btree::compare_names(&au, &bu, binary))
}

fn compare_extent_keys(a: &[u8], b: &[u8]) -> Option<std::cmp::Ordering> {
    let key_tuple = |r: &[u8]| -> Option<(u32, u8, u32)> {
        let fork_type = *r.get(2)?;
        let file_id = be32(r, 4)?;
        let start = be32(r, 8)?;
        Some((file_id, fork_type, start))
    };
    Some(key_tuple(a)?.cmp(&key_tuple(b)?))
}

/// Write modified Allocation File bytes back to its physical extents.
fn build_alloc_patches(
    vh: &VolumeHeader,
    extents: &[(u32, u32)],
    bm: &[u8],
    diff_ranges: &[(usize, usize)],
) -> Option<Vec<RepairPatch>> {
    let bs = u64::from(vh.block_size);
    let mut patches = Vec::new();
    for &(start, end) in diff_ranges {
        let mut cur = start as u64;
        let stop = end as u64;
        while cur < stop {
            let lbn = cur / bs;
            let in_blk = cur % bs;
            let mut acc = 0u64;
            let mut pbn = None;
            for &(s, c) in extents {
                let end_run = acc.saturating_add(u64::from(c));
                if lbn < end_run {
                    pbn = Some(s.saturating_add((lbn - acc) as u32));
                    break;
                }
                acc = end_run;
            }
            let pbn = pbn?;
            let take = ((bs - in_blk).min(stop - cur)) as usize;
            let off = vh.block_byte_offset(pbn)?.checked_add(in_blk)?;
            patches.push(RepairPatch {
                offset: off,
                bytes: bm[cur as usize..cur as usize + take].to_vec(),
                code: "HFS_RECLAIM_ORPHAN_BITMAP".into(),
                location: format!("Allocation File block {pbn} +{in_blk}"),
                detail: format!("Cleared orphan allocation block bit(s) ({take} byte(s))."),
            });
            cur += take as u64;
        }
    }
    Some(patches)
}

/// Check an HFS+ or HFSX volume and plan safe offline repairs when eligible.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let mut patches = Vec::new();
    let mut warnings = Vec::new();

    if reader.length < L::VH_OFFSET + L::VH_SIZE as u64 {
        return FsCheckOutcome {
            filesystem: "hfs+".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "HFS_TRUNCATED",
                false,
                "offset 0",
                "Source is smaller than an HFS+ Volume Header.",
            )],
            patches,
            warnings,
            partition_table: None,
        };
    }

    let head = read_bytes(reader, 0, reader.length.min(8192)).unwrap_or_default();
    let wrapper_off = crate::fs_mac::hfs::probe_head(&head)
        .map(|(_, off)| off)
        .unwrap_or(0);
    let vol_len = reader.length.saturating_sub(wrapper_off);
    let prim_off = wrapper_off + L::VH_OFFSET;
    let alt_off = wrapper_off + vol_len.saturating_sub(L::ALT_VH_FROM_END);

    let prim_raw = read_bytes(reader, prim_off, L::VH_SIZE as u64).unwrap_or_default();
    let alt_raw = if vol_len >= L::ALT_VH_FROM_END + L::VH_SIZE as u64 {
        read_bytes(reader, alt_off, L::VH_SIZE as u64).unwrap_or_default()
    } else {
        Vec::new()
    };

    let prim_vh = VolumeHeader::parse(&prim_raw, wrapper_off, vol_len, "primary");
    let alt_vh = VolumeHeader::parse(&alt_raw, wrapper_off, vol_len, "alternate");

    let (vh, mut vh_raw, mut write_prim, mut write_alt) = match (prim_vh, alt_vh) {
        (Some(p), Some(_a)) => {
            // Compare core geometry & special file descriptors (ignoring timestamps/freeBlocks checked below).
            let core_eq = prim_raw[0..8] == alt_raw[0..8]
                && prim_raw[0x28..0x30] == alt_raw[0x28..0x30]
                && prim_raw[0x70..0x1B0] == alt_raw[0x70..0x1B0];
            if !core_eq {
                issues.push(CheckIssue::warn(
                    "HFS_ALT_VH_MISMATCH",
                    true,
                    format!("offset {alt_off}"),
                    "HFS+ Alternate Volume Header differs from Primary Volume Header.",
                ));
                (p, prim_raw, false, true)
            } else {
                (p, prim_raw, false, false)
            }
        }
        (Some(p), None) => {
            issues.push(CheckIssue::warn(
                "HFS_ALT_VH_MISMATCH",
                true,
                format!("offset {alt_off}"),
                "HFS+ Alternate Volume Header is missing or damaged; syncing from Primary.",
            ));
            (p, prim_raw, false, true)
        }
        (None, Some(a)) => {
            issues.push(CheckIssue::error(
                "HFS_PRIMARY_VH_DAMAGED",
                true,
                format!("offset {prim_off}"),
                "Primary HFS+ Volume Header is damaged; valid Alternate Volume Header found.",
            ));
            (a, alt_raw, true, false)
        }
        (None, None) => {
            return FsCheckOutcome {
                filesystem: "hfs+".into(),
                repair_supported: false,
                issues: vec![CheckIssue::error(
                    "HFS_VH_DAMAGED",
                    false,
                    format!("offset {prim_off}"),
                    "Both Primary and Alternate HFS+ Volume Headers are damaged.",
                )],
                patches,
                warnings,
                partition_table: None,
            };
        }
    };

    let fs_label = vh.kind.name().to_string();
    let mut unsafe_state = false;

    if !vh.unmounted_cleanly {
        unsafe_state = true;
        issues.push(CheckIssue::warn(
            "HFS_DIRTY_FLAG",
            false,
            "Volume Header attributes",
            "HFS+ kHFSVolumeUnmountedBit is cleared (volume was not unmounted cleanly).",
        ));
    }

    let mut media = ReaderMedia(reader);
    let alloc_extents: Vec<(u32, u32)> = vh
        .allocation_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    let mut alloc_bytes = Vec::new();
    {
        let alloc_reader = ForkReader::new(
            alloc_extents.clone(),
            vh.allocation_file.logical_size,
            vh.block_size,
        );
        match alloc_reader.read_at(&mut media, &vh, 0, vh.allocation_file.logical_size as usize) {
            Ok(b) => alloc_bytes = b,
            Err(e) => {
                unsafe_state = true;
                issues.push(CheckIssue::error(
                    "HFS_ALLOCATION_UNREADABLE",
                    false,
                    "Allocation File",
                    format!("Could not read HFS+ Allocation File: {e}"),
                ));
            }
        }
    }

    // Check Extents Overflow B-tree linkage & ordering.
    let ext_inline: Vec<(u32, u32)> = vh
        .extents_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    if !ext_inline.is_empty() && vh.extents_file.logical_size > 0 {
        let ext_fork = ForkReader::new(
            ext_inline.clone(),
            vh.extents_file.logical_size,
            vh.block_size,
        );
        if !check_btree_links_and_order(
            &mut media,
            &vh,
            &ext_fork,
            false,
            true,
            "Extents Overflow",
            &mut issues,
        ) {
            unsafe_state = true;
        }
    }
    let extents_map = match catalog::read_extents_tree(&mut media, &vh, &mut warnings) {
        Ok(m) => m,
        Err(e) => {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                "Extents Overflow",
                format!("Failed reading Extents Overflow B-tree: {e}"),
            ));
            catalog::ExtentsMap::default()
        }
    };

    // Check Catalog B-tree linkage & ordering.
    let (cat_extents, _cat_complete) =
        extents_map.resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
    let cat_fork = ForkReader::new(
        cat_extents.clone(),
        vh.catalog_file.logical_size,
        vh.block_size,
    );
    let binary_cmp = btree::read_header(&cat_fork, &mut media, &vh)
        .is_ok_and(|h| h.key_compare_type == L::BT_KEY_COMPARE_BINARY);
    if !check_btree_links_and_order(
        &mut media,
        &vh,
        &cat_fork,
        true,
        binary_cmp,
        "Catalog",
        &mut issues,
    ) {
        unsafe_state = true;
    }

    let cat_snap = match catalog::read_catalog_tree(&mut media, &vh, &extents_map, &mut warnings) {
        Ok((s, _)) => s,
        Err(e) => {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "HFS_BTREE_CORRUPT",
                false,
                "Catalog",
                format!("Failed reading Catalog B-tree: {e}"),
            ));
            catalog::CatalogSnapshot {
                header: btree::BTreeHeader {
                    root_node: 0,
                    first_leaf_node: 0,
                    node_size: 4096,
                    total_nodes: 0,
                    key_compare_type: L::BT_KEY_COMPARE_CASE_FOLDING,
                    big_keys: true,
                },
                case_sensitive: false,
                folders: Default::default(),
                files: Vec::new(),
                limited: false,
            }
        }
    };

    // Check journal checksum & dirty flag.
    if vh.journaled {
        match journal::scan(&mut media, &vh, &cat_extents, cat_snap.header.node_size) {
            Ok(jscan) => {
                if jscan.dirty {
                    unsafe_state = true;
                    issues.push(CheckIssue::error(
                        "HFS_JOURNAL_DIRTY",
                        false,
                        "HFS+ journal",
                        "HFS+ journal has uncommitted transactions (start != end); run `necrofs dump` first and use macOS diskutil/fsck_hfs.",
                    ));
                }
                if jscan.damaged {
                    unsafe_state = true;
                    issues.push(CheckIssue::error(
                        "HFS_JOURNAL_CHECKSUM_BAD",
                        false,
                        "HFS+ journal",
                        "HFS+ journal header or block list failed TN1150 checksum validation.",
                    ));
                }
            }
            Err(e) => {
                unsafe_state = true;
                issues.push(CheckIssue::error(
                    "HFS_JOURNAL_CHECKSUM_BAD",
                    false,
                    "HFS+ journal",
                    format!("HFS+ journal scan failed: {e}"),
                ));
            }
        }
    }

    // Collect all live & system allocation block claims.
    let mut owner: HashMap<u32, String> = HashMap::new();
    let mut crosslinked = BTreeSet::new();
    let mut claim_extents = |exts: &[(u32, u32)],
                             label: &str,
                             issues: &mut Vec<CheckIssue>,
                             unsafe_state: &mut bool| {
        for &(start, count) in exts {
            if count == 0 {
                continue;
            }
            if start >= vh.total_blocks
                || u64::from(start).saturating_add(u64::from(count)) > u64::from(vh.total_blocks)
            {
                *unsafe_state = true;
                issues.push(CheckIssue::error(
                    "HFS_BLOCK_OUT_OF_RANGE",
                    false,
                    label.to_string(),
                    format!("{label} references out-of-range extent ({start}, {count})."),
                ));
                continue;
            }
            for b in start..start.saturating_add(count) {
                if let Some(prev) = owner.get(&b)
                    && prev != label
                    && crosslinked.insert(b)
                {
                    *unsafe_state = true;
                    issues.push(CheckIssue::error(
                        "HFS_CROSSLINKED_BLOCK",
                        false,
                        format!("block {b}"),
                        format!(
                            "Allocation block {b} is cross-linked between '{prev}' and '{label}'."
                        ),
                    ));
                } else {
                    owner.entry(b).or_insert_with(|| label.to_string());
                }
            }
        }
    };

    // Volume header blocks (primary & alternate).
    let bs = u64::from(vh.block_size);
    let prim_blk = (L::VH_OFFSET / bs) as u32;
    let alt_blk = (vol_len.saturating_sub(L::ALT_VH_FROM_END) / bs) as u32;
    claim_extents(
        &[(prim_blk, 1)],
        "$VolumeHeader",
        &mut issues,
        &mut unsafe_state,
    );
    claim_extents(
        &[(alt_blk, 1)],
        "$VolumeHeader",
        &mut issues,
        &mut unsafe_state,
    );

    // Special files.
    claim_extents(
        &alloc_extents,
        "$AllocationFile",
        &mut issues,
        &mut unsafe_state,
    );
    claim_extents(&ext_inline, "$ExtentsFile", &mut issues, &mut unsafe_state);
    claim_extents(&cat_extents, "$CatalogFile", &mut issues, &mut unsafe_state);
    let attr_exts: Vec<(u32, u32)> = vh
        .attributes_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    if !attr_exts.is_empty() {
        claim_extents(
            &attr_exts,
            "$AttributesFile",
            &mut issues,
            &mut unsafe_state,
        );
    }
    if let Some(startup) = ForkData::parse(&vh_raw, VH_STARTUP_FILE) {
        let s_exts: Vec<(u32, u32)> = startup
            .extents
            .iter()
            .copied()
            .filter(|&(_, c)| c > 0)
            .collect();
        if !s_exts.is_empty() {
            claim_extents(&s_exts, "$StartupFile", &mut issues, &mut unsafe_state);
        }
    }

    // Journal Info Block and Journal Buffer blocks.
    if vh.journaled && vh.journal_info_block != 0 {
        claim_extents(
            &[(vh.journal_info_block, 1)],
            "$JournalInfoBlock",
            &mut issues,
            &mut unsafe_state,
        );
        if let Some(jib_off) = vh.block_byte_offset(vh.journal_info_block)
            && let Some(jib) = read_bytes(reader, jib_off, L::JIB_SIZE as u64)
        {
            let j_flags = be32(&jib, L::JIB_FLAGS).unwrap_or(0);
            if j_flags & L::JIB_IN_FS != 0 && j_flags & L::JIB_ON_OTHER_DEVICE == 0 {
                let j_off = be64(&jib, L::JIB_OFFSET).unwrap_or(0);
                let j_len = be64(&jib, L::JIB_SIZE_FIELD).unwrap_or(0);
                if j_len > 0 {
                    let first_b = (j_off / bs) as u32;
                    let cnt_b = (j_off + j_len)
                        .div_ceil(bs)
                        .saturating_sub(u64::from(first_b)) as u32;
                    claim_extents(
                        &[(first_b, cnt_b)],
                        "$Journal",
                        &mut issues,
                        &mut unsafe_state,
                    );
                }
            }
        }
    }

    // All live catalog files (data & resource forks).
    for f in &cat_snap.files {
        let label = format!("CNID {} ({})", f.file_id, f.name);
        if !f.data_fork.is_empty() {
            let (exts, _) = extents_map.resolve(f.file_id, L::FORK_TYPE_DATA, &f.data_fork);
            claim_extents(&exts, &label, &mut issues, &mut unsafe_state);
        }
        if !f.resource_fork.is_empty() {
            let (exts, _) = extents_map.resolve(f.file_id, L::FORK_TYPE_RESOURCE, &f.resource_fork);
            claim_extents(
                &exts,
                &format!("{label}.rsrc"),
                &mut issues,
                &mut unsafe_state,
            );
        }
    }

    // Compare Allocation File MSB-first bitmap vs claimed blocks.
    let mut free_blocks_actual = vh.free_blocks;
    if !alloc_bytes.is_empty() {
        let mut unalloc = BTreeSet::new();
        let mut orphans = Vec::new();
        let mut free_cnt = 0u32;
        for blk in 0..vh.total_blocks {
            let marked = msb_test(&alloc_bytes, blk);
            let used = owner.contains_key(&blk);
            if used && !marked && unalloc.insert(blk) {
                unsafe_state = true;
                issues.push(CheckIssue::error(
                    "HFS_UNALLOCATED_IN_USE",
                    false,
                    format!("block {blk}"),
                    format!("Allocation block {blk} is owned by '{}' but marked free in Allocation File.", owner[&blk]),
                ));
            } else if marked && !used {
                orphans.push(blk);
            } else if !marked {
                free_cnt += 1;
            }
        }
        if !orphans.is_empty() {
            issues.push(CheckIssue::warn(
                "HFS_ORPHAN_BITMAP_BITS",
                !unsafe_state,
                format!("{} block(s)", orphans.len()),
                format!(
                    "{} block(s) are marked allocated in HFS+ Allocation File but unused by any live or system fork (first: block {}).",
                    orphans.len(),
                    orphans[0]
                ),
            ));
            if !unsafe_state {
                let mut touched = BTreeSet::new();
                for &blk in &orphans {
                    msb_clear(&mut alloc_bytes, blk);
                    touched.insert((blk / 8) as usize);
                }
                free_cnt = free_cnt.saturating_add(orphans.len() as u32);
                let mut diff_ranges: Vec<(usize, usize)> = Vec::new();
                for bi in touched {
                    if let Some(last) = diff_ranges.last_mut()
                        && last.1 == bi
                    {
                        last.1 = bi + 1;
                    } else {
                        diff_ranges.push((bi, bi + 1));
                    }
                }
                if let Some(bp) =
                    build_alloc_patches(&vh, &alloc_extents, &alloc_bytes, &diff_ranges)
                {
                    patches.extend(bp);
                }
            }
        }
        free_blocks_actual = free_cnt;
    }

    if free_blocks_actual != vh.free_blocks && !unsafe_state {
        issues.push(CheckIssue::warn(
            "HFS_FREE_BLOCKS_MISMATCH",
            true,
            "Volume Header freeBlocks",
            format!(
                "Volume Header freeBlocks is {}, actual free allocation blocks is {free_blocks_actual}.",
                vh.free_blocks
            ),
        ));
        put_be32(&mut vh_raw, L::VH_FREE_BLOCKS, free_blocks_actual);
        write_prim = true;
        write_alt = true;
    }

    if write_prim {
        patches.push(RepairPatch {
            offset: prim_off,
            bytes: vh_raw.clone(),
            code: "HFS_REPAIR_PRIMARY_VH".into(),
            location: format!("offset {prim_off}"),
            detail: "Restored/updated Primary HFS+ Volume Header.".into(),
        });
    }
    if write_alt && !unsafe_state {
        patches.push(RepairPatch {
            offset: alt_off,
            bytes: vh_raw,
            code: "HFS_REPAIR_ALT_VH".into(),
            location: format!("offset {alt_off}"),
            detail: "Synchronized/updated Alternate HFS+ Volume Header.".into(),
        });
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
