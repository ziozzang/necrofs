//! Selective zero-fill planner for HFS+ and HFSX volumes (Apple TN1150).
//!
//! Zeroes unshared data and resource fork blocks (respecting hard-link `iNode<N>` reference
//! counts), zeroes matching Catalog and Extents Overflow leaf record payloads while keeping
//! B-tree record offset tables valid for siblings, and scrubs matching catalog/extents copies
//! inside the circular journal buffer while recomputing `block_list_header` and `journal_header`
//! checksums.

use super::io::{Patch, PatchData, SkippedRange, WipePlan};
use super::path_matches;
use crate::error::Result;
use crate::fs_mac::hfs::{
    btree::{self, ForkReader},
    catalog::{self, CatalogEntry, ExtentsMap, FileRecord},
    journal,
    volume::Volume,
};
use crate::fs_mac::{layout::hfs as L, normalize_mac_name};
use crate::progress::Progress;
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet, HashSet};

fn read_ring(buf: &[u8], jhdr_size: u64, rel_off: u64, len: usize) -> Option<Vec<u8>> {
    let j_size = buf.len() as u64;
    if jhdr_size >= j_size || rel_off < jhdr_size || rel_off >= j_size {
        return None;
    }
    if len as u64 > j_size - jhdr_size {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    let mut pos = rel_off;
    let mut left = len;
    while left > 0 {
        let avail = (j_size - pos) as usize;
        let take = left.min(avail);
        let s = pos as usize;
        out.extend_from_slice(buf.get(s..s + take)?);
        pos += take as u64;
        if pos >= j_size {
            pos = jhdr_size;
        }
        left -= take;
    }
    Some(out)
}

fn write_ring(buf: &mut [u8], jhdr_size: u64, rel_off: u64, data: &[u8]) {
    let j_size = buf.len() as u64;
    let mut pos = rel_off;
    let mut written = 0usize;
    while written < data.len() {
        let avail = (j_size - pos) as usize;
        let take = (data.len() - written).min(avail);
        let s = pos as usize;
        buf[s..s + take].copy_from_slice(&data[written..written + take]);
        pos += take as u64;
        if pos >= j_size {
            pos = jhdr_size;
        }
        written += take;
    }
}

fn read_u16_end(b: &[u8], at: usize, big: bool) -> u16 {
    let pair = [b[at], b[at + 1]];
    if big {
        u16::from_be_bytes(pair)
    } else {
        u16::from_le_bytes(pair)
    }
}
fn read_u32_end(b: &[u8], at: usize, big: bool) -> u32 {
    let q = [b[at], b[at + 1], b[at + 2], b[at + 3]];
    if big {
        u32::from_be_bytes(q)
    } else {
        u32::from_le_bytes(q)
    }
}
fn write_u32_end(b: &mut [u8], at: usize, v: u32, big: bool) {
    let raw = if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    };
    b[at..at + 4].copy_from_slice(&raw);
}
fn write_u64_end(b: &mut [u8], at: usize, v: u64, big: bool) {
    let raw = if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    };
    b[at..at + 8].copy_from_slice(&raw);
}

fn file_path(
    rec: &FileRecord,
    live_folders: &BTreeMap<u32, catalog::FolderRecord>,
    extra_folders: &BTreeMap<u32, catalog::FolderRecord>,
) -> String {
    let parent = catalog::folder_path(rec.parent_id, live_folders, extra_folders)
        .unwrap_or_else(|| format!("/lost+found/dir_{}", rec.parent_id));
    catalog::join_path(&parent, &rec.name)
}

/// Zero matching Catalog B-tree leaf record payloads inside `node`, keeping offset table entries
/// intact so all sibling records remain valid and parseable.
fn scrub_catalog_leaf_node(node: &mut [u8], matched_ids: &HashSet<u32>) -> bool {
    let Ok(parsed) = btree::parse_node(node) else {
        return false;
    };
    if parsed.kind != L::BT_KIND_LEAF {
        return false;
    }
    let nsize = node.len();
    let num = parsed.records.len();
    let mut changed = false;
    let mut prev_off = u16::from_be_bytes([node[nsize - 2], node[nsize - 1]]) as usize;
    for i in 0..num {
        let next_pos = nsize - 2 * (i + 2);
        let next_off = u16::from_be_bytes([node[next_pos], node[next_pos + 1]]) as usize;
        if prev_off >= L::BT_NODE_DESC_SIZE && next_off >= prev_off && next_off <= nsize {
            let matched = match catalog::parse_catalog_record(&node[prev_off..next_off]) {
                Some(CatalogEntry::File(f)) => matched_ids.contains(&f.file_id),
                Some(CatalogEntry::Thread { cnid, .. }) => matched_ids.contains(&cnid),
                _ => false,
            };
            if matched {
                node[prev_off..next_off].fill(0);
                changed = true;
            }
        }
        prev_off = next_off;
    }
    changed
}

/// Zero matching Extents Overflow B-tree leaf record payloads inside `node`.
fn scrub_extents_leaf_node(node: &mut [u8], matched_ids: &HashSet<u32>) -> bool {
    let Ok(parsed) = btree::parse_node(node) else {
        return false;
    };
    if parsed.kind != L::BT_KIND_LEAF {
        return false;
    }
    let nsize = node.len();
    let num = parsed.records.len();
    let mut changed = false;
    let mut prev_off = u16::from_be_bytes([node[nsize - 2], node[nsize - 1]]) as usize;
    for i in 0..num {
        let next_pos = nsize - 2 * (i + 2);
        let next_off = u16::from_be_bytes([node[next_pos], node[next_pos + 1]]) as usize;
        if prev_off >= L::BT_NODE_DESC_SIZE
            && next_off >= prev_off
            && next_off <= nsize
            && let Some(((fid, _, _), _)) = catalog::parse_extent_record(&node[prev_off..next_off])
            && matched_ids.contains(&fid)
        {
            node[prev_off..next_off].fill(0);
            changed = true;
        }
        prev_off = next_off;
    }
    changed
}

/// Check if a block list checksum originally covered the full header or just the active prefix.
fn reseal_blhdr(blhdr: &mut [u8], num_blocks: usize, big: bool) {
    let stored = read_u32_end(blhdr, L::BLHDR_CHECKSUM, big);
    let mut full_probe = blhdr.to_vec();
    full_probe[L::BLHDR_CHECKSUM..L::BLHDR_CHECKSUM + 4].fill(0);
    let active_len = (L::BLHDR_BINFO_OFF + num_blocks * L::BINFO_SIZE).min(blhdr.len());
    let use_full = journal::calc_checksum(&full_probe) == stored
        || journal::calc_checksum(&full_probe[..active_len]) != stored;
    let new_sum = if use_full {
        journal::calc_checksum(&full_probe)
    } else {
        journal::calc_checksum(&full_probe[..active_len])
    };
    write_u32_end(blhdr, L::BLHDR_CHECKSUM, new_sum, big);
}

fn spans_contain(spans: &[(u64, u64)], off: u64, len: u64) -> bool {
    let end = off.saturating_add(len);
    spans.iter().any(|&(s, l)| off >= s && end <= s + l)
}

/// Build the selective wipe plan for an HFS+ or HFSX volume.
pub(crate) fn plan(
    reader: &mut BlockReader,
    patterns: &[String],
    clear_journal: bool,
    progress: &Progress,
) -> Result<WipePlan> {
    let vol = Volume::open(reader, progress)?;
    let vh = &vol.header;
    let case_insensitive = !vol.catalog.case_sensitive;
    let mut plan = WipePlan {
        filesystem: vh.kind.name(),
        ..Default::default()
    };

    let bs = u64::from(vh.block_size);
    let priv_dir_id = vol
        .catalog
        .folders
        .values()
        .find(|f| f.parent_id == L::CNID_ROOT_FOLDER && f.name == L::PRIVATE_DATA_DIR)
        .map(|f| f.folder_id);
    let j_priv_dir_id = priv_dir_id.or_else(|| {
        vol.journal
            .folder_records
            .values()
            .find(|f| f.parent_id == L::CNID_ROOT_FOLDER && f.name == L::PRIVATE_DATA_DIR)
            .map(|f| f.folder_id)
    });

    let mut combined_extents: ExtentsMap = vol.extents.clone();
    combined_extents.merge_fallback(&vol.journal.extents_map);

    // Protect all system metadata blocks.
    let mut protected_blocks: HashSet<u32> = HashSet::new();
    protected_blocks.insert(0);
    protected_blocks.insert(vh.total_blocks.saturating_sub(1));
    if vh.journal_info_block != 0 {
        protected_blocks.insert(vh.journal_info_block);
    }
    for fork in [
        &vh.allocation_file,
        &vh.extents_file,
        &vh.catalog_file,
        &vh.attributes_file,
    ] {
        for &(start, count) in &fork.extents {
            for b in start..start.saturating_add(count) {
                protected_blocks.insert(b);
            }
        }
    }

    let mut matched_file_ids: HashSet<u32> = HashSet::new();
    let mut protected_file_ids: HashSet<u32> = HashSet::new();
    let mut protected_hardlinks: HashSet<u32> = HashSet::new();
    let mut matched_hardlinks: HashSet<u32> = HashSet::new();
    let mut target_blocks: BTreeSet<u32> = BTreeSet::new();
    let mut matched_live_blocks: HashSet<u32> = HashSet::new();

    let match_norm = |path: &str| {
        let norm = normalize_mac_name(path.to_owned());
        path_matches(patterns, &norm, case_insensitive)
            || path_matches(patterns, &format!("{norm}.rsrc"), case_insensitive)
    };

    // Inspect live catalog files.
    for f in &vol.catalog.files {
        if Some(f.parent_id) == priv_dir_id {
            continue;
        }
        let path = file_path(f, &vol.catalog.folders, &BTreeMap::new());
        let is_match = match_norm(&path);
        let (target_rec, hlink) = if f.is_hard_link() {
            (
                vol.private_inodes.get(&f.special).unwrap_or(f),
                Some(f.special),
            )
        } else {
            (f, None)
        };
        let (dext, _) =
            vol.extents
                .resolve(target_rec.file_id, L::FORK_TYPE_DATA, &target_rec.data_fork);
        let (rext, _) = vol.extents.resolve(
            target_rec.file_id,
            L::FORK_TYPE_RESOURCE,
            &target_rec.resource_fork,
        );
        if is_match {
            plan.matched_paths.push(path);
            matched_file_ids.insert(f.file_id);
            if let Some(ino) = hlink {
                matched_hardlinks.insert(ino);
            } else {
                for (start, count) in dext.into_iter().chain(rext) {
                    for b in start..start.saturating_add(count) {
                        target_blocks.insert(b);
                        matched_live_blocks.insert(b);
                    }
                }
            }
        } else {
            protected_file_ids.insert(f.file_id);
            if let Some(ino) = hlink {
                protected_hardlinks.insert(ino);
            }
            for (start, count) in dext.into_iter().chain(rext) {
                for b in start..start.saturating_add(count) {
                    protected_blocks.insert(b);
                }
            }
        }
    }

    // Inspect journal catalog file records.
    for (_, _, f) in &vol.journal.file_records {
        if Some(f.parent_id) == priv_dir_id || Some(f.parent_id) == j_priv_dir_id {
            continue;
        }
        if f.parent_id == L::CNID_ROOT_FOLDER && f.name == L::PRIVATE_DATA_DIR {
            continue;
        }
        let path = file_path(f, &vol.catalog.folders, &vol.journal.folder_records);
        let is_match = match_norm(&path);
        let (target_rec, hlink) = if f.is_hard_link() {
            (
                vol.journal_private_inodes
                    .get(&f.special)
                    .or_else(|| vol.private_inodes.get(&f.special))
                    .unwrap_or(f),
                Some(f.special),
            )
        } else {
            (f, None)
        };
        let (dext, _) =
            combined_extents.resolve(target_rec.file_id, L::FORK_TYPE_DATA, &target_rec.data_fork);
        let (rext, _) = combined_extents.resolve(
            target_rec.file_id,
            L::FORK_TYPE_RESOURCE,
            &target_rec.resource_fork,
        );
        if is_match {
            plan.matched_paths.push(path);
            matched_file_ids.insert(f.file_id);
            if let Some(ino) = hlink {
                matched_hardlinks.insert(ino);
            } else {
                for (start, count) in dext.into_iter().chain(rext) {
                    for b in start..start.saturating_add(count) {
                        target_blocks.insert(b);
                    }
                }
            }
        } else {
            if let Some(ino) = hlink {
                protected_hardlinks.insert(ino);
            }
            for (start, count) in dext.into_iter().chain(rext) {
                for b in start..start.saturating_add(count) {
                    protected_blocks.insert(b);
                }
            }
        }
    }

    // Handle hard-link indirect `iNode<N>` records only when no unmatched link uses `N`.
    for ino in matched_hardlinks {
        if protected_hardlinks.contains(&ino) {
            continue;
        }
        if let Some(target_rec) = vol
            .private_inodes
            .get(&ino)
            .or_else(|| vol.journal_private_inodes.get(&ino))
        {
            matched_file_ids.insert(target_rec.file_id);
            let (dext, _) = combined_extents.resolve(
                target_rec.file_id,
                L::FORK_TYPE_DATA,
                &target_rec.data_fork,
            );
            let (rext, _) = combined_extents.resolve(
                target_rec.file_id,
                L::FORK_TYPE_RESOURCE,
                &target_rec.resource_fork,
            );
            for (start, count) in dext.into_iter().chain(rext) {
                for b in start..start.saturating_add(count) {
                    target_blocks.insert(b);
                }
            }
        }
    }

    // Never wipe records belonging to an unmatched live file ID.
    matched_file_ids.retain(|id| !protected_file_ids.contains(id));

    // 1. Zero unshared data and resource fork blocks.
    for b in target_blocks {
        let Some(off) = vh.block_byte_offset(b) else {
            continue;
        };
        if protected_blocks.contains(&b) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: bs,
                reason: "shared_with_other_file_or_metadata".into(),
            });
            continue;
        }
        if !matched_live_blocks.contains(&b) && vol.allocation.is_allocated(b) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: bs,
                reason: "block_allocated_by_unknown_owner".into(),
            });
            continue;
        }
        plan.patches.push(Patch {
            offset: off,
            data: PatchData::Zeros(bs),
            kind: "data",
            detail: format!("{} fork block {b}", vh.kind.name()),
        });
    }

    // 2. Scrub matching live Catalog & Extents Overflow B-tree leaf nodes (if live files matched).
    let (cat_extents, _) =
        vol.extents
            .resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
    let node_size = usize::from(vol.catalog.header.node_size.max(512));
    if !matched_file_ids.is_empty() && !cat_extents.is_empty() {
        let cat_fork = ForkReader::new(
            cat_extents.clone(),
            vh.catalog_file.logical_size,
            vh.block_size,
        );
        for node_idx in 1..vol.catalog.header.total_nodes {
            let log_off = u64::from(node_idx) * node_size as u64;
            let Ok(mut node_buf) = cat_fork.read_at(reader, vh, log_off, node_size) else {
                continue;
            };
            if scrub_catalog_leaf_node(&mut node_buf, &matched_file_ids)
                && let Some(pbn) = cat_fork.map_block(log_off / bs)
                && let Some(base) = vh.block_byte_offset(pbn)
            {
                let in_blk = log_off % bs;
                plan.patches.push(Patch {
                    offset: base + in_blk,
                    data: PatchData::Bytes(node_buf),
                    kind: "catalog",
                    detail: format!("HFS+ live catalog leaf node {node_idx} scrubbed"),
                });
            }
        }

        // Live Extents Overflow B-tree.
        let ext_extents: Vec<(u32, u32)> = vh
            .extents_file
            .extents
            .iter()
            .copied()
            .filter(|&(_, c)| c > 0)
            .collect();
        if !ext_extents.is_empty() {
            let ext_fork =
                ForkReader::new(ext_extents, vh.extents_file.logical_size, vh.block_size);
            if let Ok(hdr) = btree::read_header(&ext_fork, reader, vh) {
                let ens = usize::from(hdr.node_size.max(512));
                for node_idx in 1..hdr.total_nodes {
                    let log_off = u64::from(node_idx) * ens as u64;
                    let Ok(mut node_buf) = ext_fork.read_at(reader, vh, log_off, ens) else {
                        continue;
                    };
                    if scrub_extents_leaf_node(&mut node_buf, &matched_file_ids)
                        && let Some(pbn) = ext_fork.map_block(log_off / bs)
                        && let Some(base) = vh.block_byte_offset(pbn)
                    {
                        let in_blk = log_off % bs;
                        plan.patches.push(Patch {
                            offset: base + in_blk,
                            data: PatchData::Bytes(node_buf),
                            kind: "metadata",
                            detail: format!("HFS+ live extents leaf node {node_idx} scrubbed"),
                        });
                    }
                }
            }
        }
    }

    // 3. Scrub or clear the circular HFS+ journal buffer and recompute checksums.
    if vh.journaled
        && vh.journal_info_block != 0
        && let Some(jib_off) = vh.block_byte_offset(vh.journal_info_block)
    {
        let mut jib = vec![0u8; L::JIB_SIZE];
        if reader.read(jib_off, &mut jib).is_ok() {
            let flags = u32::from_be_bytes([jib[0], jib[1], jib[2], jib[3]]);
            let j_rel_off = u64::from_be_bytes([
                jib[L::JIB_OFFSET],
                jib[L::JIB_OFFSET + 1],
                jib[L::JIB_OFFSET + 2],
                jib[L::JIB_OFFSET + 3],
                jib[L::JIB_OFFSET + 4],
                jib[L::JIB_OFFSET + 5],
                jib[L::JIB_OFFSET + 6],
                jib[L::JIB_OFFSET + 7],
            ]);
            let j_size = u64::from_be_bytes([
                jib[L::JIB_SIZE_FIELD],
                jib[L::JIB_SIZE_FIELD + 1],
                jib[L::JIB_SIZE_FIELD + 2],
                jib[L::JIB_SIZE_FIELD + 3],
                jib[L::JIB_SIZE_FIELD + 4],
                jib[L::JIB_SIZE_FIELD + 5],
                jib[L::JIB_SIZE_FIELD + 6],
                jib[L::JIB_SIZE_FIELD + 7],
            ]);
            if flags & L::JIB_IN_FS != 0
                && flags & L::JIB_ON_OTHER_DEVICE == 0
                && j_size > L::JHDR_MIN_SIZE as u64
                && j_size <= L::MAX_JOURNAL_BYTES
                && let Some(j_abs_off) = vh.volume_offset.checked_add(j_rel_off)
                && j_abs_off.saturating_add(j_size) <= vh.volume_offset + vh.volume_len
            {
                let mut jbuf = vec![0u8; j_size as usize];
                reader.read(j_abs_off, &mut jbuf)?;
                let big = u32::from_be_bytes([jbuf[0], jbuf[1], jbuf[2], jbuf[3]]) == L::JHDR_MAGIC
                    && u32::from_be_bytes([jbuf[4], jbuf[5], jbuf[6], jbuf[7]])
                        == L::JHDR_ENDIAN_MAGIC;
                let le = u32::from_le_bytes([jbuf[0], jbuf[1], jbuf[2], jbuf[3]]) == L::JHDR_MAGIC
                    && u32::from_le_bytes([jbuf[4], jbuf[5], jbuf[6], jbuf[7]])
                        == L::JHDR_ENDIAN_MAGIC;
                if big || le {
                    let jhdr_size = read_u32_end(&jbuf, L::JHDR_JHDR_SIZE_OFF, big) as u64;
                    let blhdr_size = read_u32_end(&jbuf, L::JHDR_BLHDR_SIZE_OFF, big) as usize;
                    if clear_journal && jhdr_size >= L::JHDR_MIN_SIZE as u64 && jhdr_size < j_size {
                        write_u64_end(&mut jbuf, L::JHDR_START_OFF, jhdr_size, big);
                        write_u64_end(&mut jbuf, L::JHDR_END_OFF, jhdr_size, big);
                        let csum_len = if jhdr_size >= 48 && jbuf.len() >= 48 {
                            48
                        } else {
                            L::JHDR_MIN_SIZE
                        };
                        jbuf[L::JHDR_CHECKSUM_OFF..L::JHDR_CHECKSUM_OFF + 4].fill(0);
                        let sum = journal::calc_checksum(&jbuf[..csum_len]);
                        write_u32_end(&mut jbuf, L::JHDR_CHECKSUM_OFF, sum, big);
                        jbuf[jhdr_size as usize..].fill(0);
                        plan.patches.push(Patch {
                            offset: j_abs_off,
                            data: PatchData::Bytes(jbuf),
                            kind: "journal",
                            detail: "HFS+ circular journal cleared and header checksum updated"
                                .into(),
                        });
                        plan.journal_cleared = true;
                        plan.journal_blocks_scrubbed = ((j_size - jhdr_size) / 512) as usize;
                    } else if !matched_file_ids.is_empty()
                        && jhdr_size >= L::JHDR_MIN_SIZE as u64
                        && jhdr_size < j_size
                    {
                        let cat_spans: Vec<(u64, u64)> = cat_extents
                            .iter()
                            .filter(|&&(_, c)| c > 0)
                            .map(|&(s, c)| (u64::from(s) * bs, u64::from(c) * bs))
                            .collect();
                        let ext_spans: Vec<(u64, u64)> = vh
                            .extents_file
                            .extents
                            .iter()
                            .filter(|&&(_, c)| c > 0)
                            .map(|&(s, c)| (u64::from(s) * bs, u64::from(c) * bs))
                            .collect();
                        let mut any_journal_dirty = false;
                        let mut scrubbed_batches = 0usize;

                        for batch in &vol.journal.batches {
                            let Some(mut blhdr) =
                                read_ring(&jbuf, jhdr_size, batch.journal_offset, blhdr_size)
                            else {
                                continue;
                            };
                            let num_blocks =
                                read_u16_end(&blhdr, L::BLHDR_NUM_BLOCKS, big) as usize;
                            let mut batch_dirty = false;

                            // Gather contiguous catalog and extents chunks with journal ring offsets.
                            let mut cat_chunks: BTreeMap<u64, (u64, Vec<u8>)> = BTreeMap::new();
                            let mut ext_chunks: BTreeMap<u64, (u64, Vec<u8>)> = BTreeMap::new();
                            for copy in &batch.copies {
                                let Some(payload) = read_ring(
                                    &jbuf,
                                    jhdr_size,
                                    copy.journal_offset,
                                    copy.size as usize,
                                ) else {
                                    continue;
                                };
                                let vol_off = copy.sector.saturating_mul(512);
                                if spans_contain(&cat_spans, vol_off, u64::from(copy.size)) {
                                    cat_chunks.insert(vol_off, (copy.journal_offset, payload));
                                } else if spans_contain(&ext_spans, vol_off, u64::from(copy.size)) {
                                    ext_chunks.insert(vol_off, (copy.journal_offset, payload));
                                }
                            }

                            type MergedChunk = (u64, Vec<(u64, usize)>, Vec<u8>);
                            for (chunks, is_cat) in [(&cat_chunks, true), (&ext_chunks, false)] {
                                let mut merged: Vec<MergedChunk> = Vec::new();
                                for (&vol_off, (j_off, bytes)) in chunks {
                                    if let Some((last_off, map, buf)) = merged.last_mut()
                                        && last_off.saturating_add(buf.len() as u64) == vol_off
                                    {
                                        map.push((*j_off, bytes.len()));
                                        buf.extend_from_slice(bytes);
                                        continue;
                                    }
                                    merged.push((
                                        vol_off,
                                        vec![(*j_off, bytes.len())],
                                        bytes.clone(),
                                    ));
                                }
                                for (_, pieces, mut buf) in merged {
                                    let mut merged_dirty = false;
                                    let mut at = 0usize;
                                    while at + node_size <= buf.len() {
                                        let dirty = if is_cat {
                                            scrub_catalog_leaf_node(
                                                &mut buf[at..at + node_size],
                                                &matched_file_ids,
                                            )
                                        } else {
                                            scrub_extents_leaf_node(
                                                &mut buf[at..at + node_size],
                                                &matched_file_ids,
                                            )
                                        };
                                        merged_dirty |= dirty;
                                        at += node_size;
                                    }
                                    if merged_dirty {
                                        let mut cursor = 0usize;
                                        for (j_off, plen) in pieces {
                                            write_ring(
                                                &mut jbuf,
                                                jhdr_size,
                                                j_off,
                                                &buf[cursor..cursor + plen],
                                            );
                                            cursor += plen;
                                        }
                                        batch_dirty = true;
                                    }
                                }
                            }

                            if batch_dirty {
                                reseal_blhdr(&mut blhdr, num_blocks, big);
                                write_ring(&mut jbuf, jhdr_size, batch.journal_offset, &blhdr);
                                any_journal_dirty = true;
                                scrubbed_batches += 1;
                            }
                        }

                        if any_journal_dirty {
                            // Verify journal_header checksum remains valid and write the updated ring.
                            let csum_len = if jhdr_size >= 48 && jbuf.len() >= 48 {
                                48
                            } else {
                                L::JHDR_MIN_SIZE
                            };
                            jbuf[L::JHDR_CHECKSUM_OFF..L::JHDR_CHECKSUM_OFF + 4].fill(0);
                            let sum = journal::calc_checksum(&jbuf[..csum_len]);
                            write_u32_end(&mut jbuf, L::JHDR_CHECKSUM_OFF, sum, big);
                            plan.patches.push(Patch {
                                offset: j_abs_off,
                                data: PatchData::Bytes(jbuf),
                                kind: "journal",
                                detail: format!(
                                    "HFS+ journal scrubbed ({scrubbed_batches} block list(s) updated, checksums recomputed)"
                                ),
                            });
                            plan.journal_blocks_scrubbed = scrubbed_batches;
                        }
                    }
                }
            }
        }
    }

    Ok(plan)
}
