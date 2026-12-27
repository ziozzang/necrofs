//! Selective zero-fill planner for Ext2/Ext3/Ext4 filesystems and internal JBD2 journals.
//!
//! Protects all live files/directories and unmatched deleted files sharing any data block or
//! inode generation. Recomputes JBD2 tag and descriptor checksums (`csum_v2`/`csum_v3`) when
//! scrubbing journal metadata copies in place, or clears the entire journal cleanly when
//! `--clear-journal` is requested.

use super::io::{Patch, PatchData, SkippedRange, WipePlan};
use super::path_matches;
use crate::error::Result;
use crate::fs_ext::{
    self, dirent, history, jbd2, kernel_crc32c, layout::*, mapping, superblock::Superblock,
    volume::Volume,
};
use crate::progress::Progress;
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

struct LiveItem {
    ino: u32,
    generation: u32,
    path: String,
    is_dir: bool,
    runs: Vec<mapping::Run>,
    map_blocks: Vec<u64>,
}

/// Collect physical indirect/extent-tree metadata blocks referenced by an inode (excluding
/// data blocks and excluding the inode itself).
fn collect_map_blocks(vol: &mut Volume<'_>, inode: &[u8], flags: u32) -> Vec<u64> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Ok(root) = field::<60>(inode, I_BLOCK) else {
        return out;
    };
    if flags & 0x80000 != 0 {
        fn walk_ext(
            vol: &mut Volume<'_>,
            node: &[u8],
            depth: u16,
            seen: &mut HashSet<u64>,
            out: &mut Vec<u64>,
        ) {
            if depth == 0 || depth > 5 {
                return;
            }
            if le16(node, EH_MAGIC).ok() != Some(0xf30a) {
                return;
            }
            let Ok(count) = le16(node, EH_ENTRIES).map(usize::from) else {
                return;
            };
            let Some(entries) = node.get(EH_BYTES..) else {
                return;
            };
            for e in entries.as_chunks::<EXTENT_BYTES>().0.iter().take(count) {
                let (Ok(lo), Ok(hi)) = (le32(e, EI_LO), le16(e, EI_HI)) else {
                    continue;
                };
                let addr = (u64::from(hi) << 32) | u64::from(lo);
                if addr == 0 || addr >= vol.fs.block_count || !seen.insert(addr) {
                    continue;
                }
                out.push(addr);
                if depth > 1
                    && let Ok(child) = vol.block(addr)
                {
                    walk_ext(vol, &child, depth - 1, seen, out);
                }
            }
        }
        if let Ok(depth) = le16(&root, EH_DEPTH) {
            walk_ext(vol, &root, depth, &mut seen, &mut out);
        }
    } else {
        fn walk_ind(
            vol: &mut Volume<'_>,
            ptr: u32,
            depth: u32,
            seen: &mut HashSet<u64>,
            out: &mut Vec<u64>,
        ) {
            if ptr == 0 || depth == 0 {
                return;
            }
            let addr = u64::from(ptr);
            if addr >= vol.fs.block_count || !seen.insert(addr) {
                return;
            }
            out.push(addr);
            if depth > 1
                && let Ok(blk) = vol.block(addr)
            {
                for chunk in blk.as_chunks::<4>().0 {
                    walk_ind(vol, u32::from_le_bytes(*chunk), depth - 1, seen, out);
                }
            }
        }
        for (slot, chunk) in root.as_chunks::<4>().0.iter().enumerate() {
            let depth = slot.saturating_sub(11) as u32;
            walk_ind(vol, u32::from_le_bytes(*chunk), depth, &mut seen, &mut out);
        }
    }
    out
}

type DirOwnerMap = HashMap<u64, (u32, u32)>;

/// Walk reachable live inodes (works on both clean volumes and dirty volumes with overlay).
fn collect_live(vol: &mut Volume<'_>) -> Result<(Vec<LiveItem>, DirOwnerMap)> {
    let mut items = Vec::new();
    let mut dir_owners: HashMap<u64, (u32, u32)> = HashMap::new();
    let mut queue = VecDeque::from([(2u32, String::from("/"))]);
    let mut visited_dirs = HashSet::new();
    let bs = vol.fs.block_size;
    let typed = vol.fs.incompat & 2 != 0;

    while let Some((ino, path)) = queue.pop_front() {
        let Ok(raw) = vol.inode(ino) else {
            continue;
        };
        let Ok(mode) = le16(&raw, I_MODE) else {
            continue;
        };
        let kind = mode & 0xf000;
        let is_dir = kind == 0x4000;
        let is_file = kind == 0x8000;
        let generation = le32(&raw, I_GENERATION).unwrap_or(0);
        let flags = le32(&raw, I_FLAGS).unwrap_or(0);
        let size = if is_dir || is_file {
            (u64::from(le32(&raw, I_SIZE_HI).unwrap_or(0)) << 32)
                | u64::from(le32(&raw, I_SIZE_LO).unwrap_or(0))
        } else {
            0
        };
        let (runs, map_blocks) = if (is_dir || is_file) && flags & (0x10000000 | 0x800 | 4) == 0 {
            let runs = mapping::runs(vol, &raw, size, flags).unwrap_or_default();
            let maps = collect_map_blocks(vol, &raw, flags);
            (runs, maps)
        } else {
            (Vec::new(), Vec::new())
        };
        if is_dir {
            if !visited_dirs.insert(ino) {
                continue;
            }
            let max_blocks = size / u64::from(bs);
            let prefix = path.trim_end_matches('/');
            for r in &runs {
                if r.unwritten {
                    continue;
                }
                for i in 0..r.length.min(max_blocks.saturating_sub(r.logical)) {
                    let pblk = r.physical + i;
                    dir_owners.insert(pblk, (ino, generation));
                    if let Ok(bytes) = vol.block(pblk)
                        && let Ok(entries) = dirent::typed_entries(&bytes, bs, typed, vol.fs.inodes)
                    {
                        for (child, name, _) in entries {
                            queue.push_back((child, format!("{prefix}/{name}")));
                        }
                    }
                }
            }
        }
        items.push(LiveItem {
            ino,
            generation,
            path,
            is_dir,
            runs,
            map_blocks,
        });
    }
    Ok((items, dir_owners))
}

fn dirblock_csum(fs: &Superblock, dir_ino: u32, dir_gen: u32, block: &[u8]) -> Option<u32> {
    if fs.ro_compat & 0x400 == 0 || block.len() < 12 {
        return None;
    }
    let tail = block.len() - 12;
    if block.get(tail..tail + 4) != Some(&[0, 0, 0, 0])
        || block.get(tail + 4..tail + 6) != Some(&12u16.to_le_bytes())
        || block.get(tail + 7) != Some(&0xDE)
    {
        return None;
    }
    let seed = fs
        .checksum_seed
        .unwrap_or_else(|| kernel_crc32c(u32::MAX, &fs.uuid));
    let mut sum = kernel_crc32c(seed, &dir_ino.to_le_bytes());
    sum = kernel_crc32c(sum, &dir_gen.to_le_bytes());
    sum = kernel_crc32c(sum, &block[..block.len() - 4]);
    Some(sum)
}

fn is_htree_root(bytes: &[u8]) -> bool {
    bytes.get(DX_INFO_LENGTH) == Some(&8)
        && bytes.get(DX_RESERVED..DX_RESERVED + 4) == Some(&[0; 4])
        && bytes.get(DE_NAME..DE_NAME + 1) == Some(b".")
        && bytes.get(DX_DOTDOT_NAME..DX_DOTDOT_NAME + 2) == Some(b"..")
        && le16(bytes, DE_RECORD).ok() == Some(12)
}

/// Scrub matching active entries and matching slack entries inside an Ext directory block,
/// preserving `rec_len` links and optionally updating the `metadata_csum` tail checksum.
fn scrub_dir_block(
    block: &mut [u8],
    fs: &Superblock,
    dir_owner: Option<(u32, u32)>,
    matched_entries: &HashSet<(u32, String)>,
    protected_entries: &HashSet<(u32, String)>,
    patterns: &[String],
    matched_only_inos: &HashSet<u32>,
) -> bool {
    let typed = fs.incompat & 2 != 0;
    let max_ino = fs.inodes;
    let bs = fs.block_size;
    if is_htree_root(block) {
        return false;
    }
    let mut changed = false;
    let mut pos = 0usize;
    let len = block.len();
    while pos < len {
        let Some(slice) = block.get(pos..) else {
            break;
        };
        let Ok(ino) = le32(slice, DE_INODE) else {
            break;
        };
        let Ok(raw_len) = le16(slice, DE_RECORD) else {
            break;
        };
        let rec_len = if bs == 65536 && raw_len == u16::MAX {
            65536
        } else {
            usize::from(raw_len)
        };
        let name_len = if typed {
            slice.get(DE_NAME_LEN).copied().map(usize::from)
        } else {
            le16(slice, DE_NAME_LEN).ok().map(usize::from)
        };
        let Some(name_len) = name_len else {
            break;
        };
        if rec_len < DE_NAME + name_len || !rec_len.is_multiple_of(4) || pos + rec_len > len {
            break;
        }
        // Skip metadata_csum tail and htree interior disguise.
        let is_tail = ino == 0 && rec_len == 12 && typed && slice.get(DE_FILE_TYPE) == Some(&0xDE);
        if is_tail {
            pos += rec_len;
            continue;
        }
        let is_htree_interior = ino == 0
            && name_len == 0
            && rec_len == slice.len()
            && le16(slice, DE_NAME).is_ok_and(|limit| {
                usize::from(limit) == (rec_len - DE_NAME) / 8
                    || usize::from(limit) + 1 == (rec_len - DE_NAME) / 8
            });
        if is_htree_interior {
            pos += rec_len;
            continue;
        }

        let name_bytes = &block[pos + DE_NAME..pos + DE_NAME + name_len];
        let label = dirent::escaped(name_bytes);
        let is_dot = name_bytes == b"." || name_bytes == b"..";

        let active_match = ino != 0
            && !is_dot
            && !protected_entries.contains(&(ino, label.clone()))
            && (matched_entries.contains(&(ino, label.clone()))
                || (matched_only_inos.contains(&ino) && path_matches(patterns, &label, false)));

        if active_match {
            // Preserve rec_len at [4..6], clear inode, name_len, file_type, and payload/slack bytes.
            block[pos..pos + 4].fill(0);
            block[pos + 6..pos + 8].fill(0);
            block[pos + DE_NAME..pos + rec_len].fill(0);
            changed = true;
        } else {
            // Check slack space inside this surviving record for nested deleted directory entries.
            let slack_start = pos + (DE_NAME + name_len).next_multiple_of(4);
            let rec_end = pos + rec_len;
            let mut stack = vec![(slack_start, rec_end)];
            while let Some((s, e)) = stack.pop() {
                if s >= e || e > len {
                    continue;
                }
                let Some((s_ino, span, s_n)) = dirent::shape(&block[s..e], typed) else {
                    continue;
                };
                if span == 0 || s + span > e {
                    continue;
                }
                let s_kind = if typed { block[s + DE_FILE_TYPE] } else { 0 };
                let s_name = &block[s + DE_NAME..s + DE_NAME + s_n];
                let valid = s_ino != 0
                    && s_ino <= max_ino
                    && s_kind <= 7
                    && !s_name.is_empty()
                    && !s_name.contains(&0)
                    && !s_name.contains(&b'/')
                    && s_name != b"."
                    && s_name != b"..";
                if valid {
                    let s_label = dirent::escaped(s_name);
                    let match_slack = !protected_entries.contains(&(s_ino, s_label.clone()))
                        && (matched_entries.contains(&(s_ino, s_label.clone()))
                            || (matched_only_inos.contains(&s_ino)
                                && path_matches(patterns, &s_label, false)));
                    let nested_start = s + (DE_NAME + s_n).next_multiple_of(4);
                    // Visit siblings/children before zeroing header bytes so boundaries stay valid.
                    stack.push((s + span, e));
                    stack.push((nested_start, s + span));
                    if match_slack {
                        // Preserve span at [4..6] so sibling traversal keeps working.
                        block[s..s + 4].fill(0);
                        block[s + 6..s + 8].fill(0);
                        block[s + DE_NAME..nested_start.min(s + span)].fill(0);
                        changed = true;
                    }
                }
            }
        }
        pos += rec_len;
    }

    if changed
        && let Some((dir_ino, dir_gen)) = dir_owner
        && let Some(sum) = dirblock_csum(fs, dir_ino, dir_gen, block)
    {
        let end = block.len();
        block[end - 4..end].copy_from_slice(&sum.to_le_bytes());
    }
    changed
}

/// Build the selective wipe plan for an Ext2/Ext3/Ext4 filesystem.
pub(crate) fn plan(
    reader: &mut BlockReader,
    patterns: &[String],
    clear_journal: bool,
    progress: &Progress,
) -> Result<WipePlan> {
    let fs = Superblock::read(reader)?;
    let has_journal = fs.compat & 4 != 0 || fs.needs_recovery;
    let mut plan = WipePlan {
        filesystem: if fs.incompat & 0x40 != 0 {
            "ext4"
        } else if has_journal {
            "ext3"
        } else {
            "ext2"
        },
        ..Default::default()
    };

    let hist = if has_journal {
        Some(history::read(reader, &fs, progress)?)
    } else {
        None
    };

    let mut vol = Volume::bootstrap(reader, &fs)?;
    if let Some(ref h) = hist
        && fs.needs_recovery
    {
        let overlay = h.journal.overlay(true)?;
        vol.install(overlay);
    }

    // Build inode-table base -> first inode number map for all groups.
    let mut tables: BTreeMap<u64, u32> = BTreeMap::new();
    let mut meta_blocks: HashSet<u64> = HashSet::new();
    meta_blocks.insert(u64::from(fs.first_data_block));
    let itable_len = (u64::from(fs.inodes_per_group) * u64::from(fs.inode_size))
        .div_ceil(u64::from(fs.block_size));
    for num in 0..fs.groups {
        let g = vol.group(num)?;
        let first_ino = (num * u64::from(fs.inodes_per_group) + 1) as u32;
        if first_ino <= fs.inodes {
            tables.insert(g.inode_table, first_ino);
        }
        meta_blocks.insert(g.block_bitmap);
        meta_blocks.insert(g.inode_bitmap);
        for b in g.inode_table..g.inode_table.saturating_add(itable_len) {
            meta_blocks.insert(b);
        }
    }

    let (live_items, dir_owners) = collect_live(&mut vol)?;

    let mut matched_live_inos: HashSet<u32> = HashSet::new();
    let mut matched_inode_gens: HashSet<(u32, u32)> = HashSet::new();
    let mut matched_only_inos: HashSet<u32> = HashSet::new();
    let mut protected_inode_gens: HashSet<(u32, u32)> = HashSet::new();
    let mut matched_entries: HashSet<(u32, String)> = HashSet::new();
    let mut protected_entries: HashSet<(u32, String)> = HashSet::new();
    let mut target_blocks: BTreeSet<u64> = BTreeSet::new();
    let mut target_map_blocks: BTreeSet<u64> = BTreeSet::new();
    let mut protected_blocks: HashSet<u64> = meta_blocks;
    let mut matched_live_blocks: HashSet<u64> = HashSet::new();

    for item in &live_items {
        let is_match = !item.is_dir && path_matches(patterns, &item.path, false);
        let base_name = item
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&item.path)
            .to_owned();
        if is_match {
            plan.matched_paths.push(item.path.clone());
            matched_live_inos.insert(item.ino);
            matched_inode_gens.insert((item.ino, item.generation));
            matched_entries.insert((item.ino, base_name));
            for r in &item.runs {
                if !r.unwritten {
                    for b in r.physical..r.physical.saturating_add(r.length) {
                        target_blocks.insert(b);
                        matched_live_blocks.insert(b);
                    }
                }
            }
            for &mb in &item.map_blocks {
                target_map_blocks.insert(mb);
            }
        } else {
            protected_inode_gens.insert((item.ino, item.generation));
            if item.ino != 2 {
                protected_entries.insert((item.ino, base_name));
            }
            for r in &item.runs {
                if !r.unwritten {
                    for b in r.physical..r.physical.saturating_add(r.length) {
                        protected_blocks.insert(b);
                    }
                }
            }
            for &mb in &item.map_blocks {
                protected_blocks.insert(mb);
            }
        }
    }

    // Match historical journal events and versions.
    let mut matched_name_blocks: HashMap<u64, Vec<(u32, String)>> = HashMap::new();
    if let Some(ref h) = hist {
        // Protect journal blocks themselves from data-block zeroing.
        for r in &h.journal.map {
            for b in r.physical..r.physical.saturating_add(r.length) {
                protected_blocks.insert(b);
            }
        }
        for ev in &h.events {
            let mut is_match = path_matches(patterns, &ev.path, false);
            if !is_match {
                is_match = ev
                    .name_evidence
                    .iter()
                    .any(|p| path_matches(patterns, p, false));
            }
            if is_match {
                plan.matched_paths.push(ev.path.clone());
                if let (Some(ino), Some(generation)) = (ev.ino, ev.generation) {
                    matched_inode_gens.insert((ino, generation));
                    matched_entries.insert((ino, ev.name.clone()));
                    for p in &ev.name_evidence {
                        let base = p.rsplit('/').next().unwrap_or(p).to_owned();
                        matched_entries.insert((ino, base));
                    }
                }
                for r in &ev.runs {
                    if !r.unwritten {
                        for b in r.physical..r.physical.saturating_add(r.length) {
                            target_blocks.insert(b);
                        }
                    }
                }
            } else {
                if let (Some(ino), Some(generation)) = (ev.ino, ev.generation) {
                    protected_inode_gens.insert((ino, generation));
                    protected_entries.insert((ino, ev.name.clone()));
                }
                for r in &ev.runs {
                    if !r.unwritten {
                        for b in r.physical..r.physical.saturating_add(r.length) {
                            protected_blocks.insert(b);
                        }
                    }
                }
            }
        }
        // Any inode number whose ONLY known generations are matched can safely match dirents.
        for &(ino, _) in &matched_inode_gens {
            if !protected_inode_gens.iter().any(|&(p_ino, _)| p_ino == ino) {
                matched_only_inos.insert(ino);
            }
        }
        for n in &h.names {
            if matched_only_inos.contains(&n.ino)
                && !protected_entries.contains(&(n.ino, n.name.clone()))
            {
                matched_name_blocks
                    .entry(n.dir_fs_block)
                    .or_default()
                    .push((n.ino, n.name.clone()));
            }
        }
    } else {
        for &(ino, _) in &matched_inode_gens {
            if !protected_inode_gens.iter().any(|&(p_ino, _)| p_ino == ino) {
                matched_only_inos.insert(ino);
            }
        }
    }

    // 1. Emit data block zero-fills (skipping any shared/reused/allocated-by-other blocks).
    let bs = u64::from(fs.block_size);
    for blk in target_blocks {
        if blk == 0 || blk >= fs.block_count {
            continue;
        }
        let off = blk * bs;
        if protected_blocks.contains(&blk) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: bs,
                reason: "shared_with_other_file_or_metadata".into(),
            });
            continue;
        }
        if !matched_live_blocks.contains(&blk) && vol.block_allocated(blk).unwrap_or(true) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: bs,
                reason: "allocated_by_unknown_owner".into(),
            });
            continue;
        }
        plan.patches.push(Patch {
            offset: off,
            data: PatchData::Zeros(bs),
            kind: "data",
            detail: format!("Ext data block {blk}"),
        });
    }

    // Zero unshared indirect/extent-tree metadata blocks belonging to matched files.
    for mb in target_map_blocks {
        if mb == 0 || mb >= fs.block_count || protected_blocks.contains(&mb) {
            continue;
        }
        plan.patches.push(Patch {
            offset: mb * bs,
            data: PatchData::Zeros(bs),
            kind: "metadata",
            detail: format!("Ext mapping block {mb}"),
        });
    }

    // 2. Zero matched inode slots in the on-disk inode table (only when generation matches and no
    //    unmatched live file shares the inode/generation).
    let inode_size = usize::from(fs.inode_size);
    let mut table_block_edits: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let per_block = fs.block_size / u32::from(fs.inode_size);
    for &(ino, generation) in &matched_inode_gens {
        if protected_inode_gens.contains(&(ino, generation)) || ino == 0 || ino > fs.inodes {
            continue;
        }
        let Ok(cur) = vol.inode_record(ino, false) else {
            continue;
        };
        if le32(&cur, I_GENERATION).ok() != Some(generation) {
            continue;
        }
        let is_free = vol.inode_free(ino).unwrap_or(false);
        if !is_free && !matched_live_inos.contains(&ino) {
            continue;
        }
        let idx = ino - 1;
        let group = vol.group(u64::from(idx / fs.inodes_per_group))?;
        let local = idx % fs.inodes_per_group;
        let blk = group.inode_table + u64::from(local / per_block);
        let slot = (local % per_block) as usize;
        let entry_buf = match table_block_edits.get_mut(&blk) {
            Some(buf) => buf,
            None => {
                let raw = vol.block(blk)?;
                table_block_edits.entry(blk).or_insert(raw)
            }
        };
        let off = slot * inode_size;
        if let Some(dst) = entry_buf.get_mut(off..off + inode_size) {
            dst.fill(0);
        }
    }
    for (blk, buf) in table_block_edits {
        plan.patches.push(Patch {
            offset: blk * bs,
            data: PatchData::Bytes(buf),
            kind: "inode",
            detail: format!("Ext inode table block {blk}"),
        });
    }

    // 3. Scrub matching active and slack entries in live directory blocks on disk.
    for (&dir_blk, &(dir_ino, dir_gen)) in &dir_owners {
        if dir_blk == 0 || dir_blk >= fs.block_count {
            continue;
        }
        let mut buf = vol.block(dir_blk)?;
        if scrub_dir_block(
            &mut buf,
            &fs,
            Some((dir_ino, dir_gen)),
            &matched_entries,
            &protected_entries,
            patterns,
            &matched_only_inos,
        ) {
            plan.patches.push(Patch {
                offset: dir_blk * bs,
                data: PatchData::Bytes(buf),
                kind: "directory",
                detail: format!("Ext directory block {dir_blk} (inode {dir_ino})"),
            });
        }
    }

    // 4. Scrub or clear the internal JBD2 journal.
    if has_journal {
        match jbd2::locate_ring(&mut vol) {
            Ok(ring) => {
                if clear_journal {
                    // Rewrite journal superblock with s_start = 0 and valid checksum.
                    let sb_phys = jbd2::physical(&ring.map, 0)?;
                    let mut sb = vol.block(sb_phys)?;
                    sb[J_START..J_START + 4].fill(0);
                    if ring.features & 24 != 0 && sb.len() >= 1024 {
                        sb[J_SUPER_CSUM..J_SUPER_CSUM + 4].fill(0);
                        let sum = jbd2::journal_crc(u32::MAX, &sb[..1024]);
                        sb[J_SUPER_CSUM..J_SUPER_CSUM + 4].copy_from_slice(&sum.to_be_bytes());
                    }
                    plan.patches.push(Patch {
                        offset: sb_phys * bs,
                        data: PatchData::Bytes(sb),
                        kind: "journal",
                        detail: "JBD2 superblock reset (s_start = 0)".into(),
                    });
                    for jblk in ring.first..ring.end {
                        let pblk = jbd2::physical(&ring.map, jblk)?;
                        plan.patches.push(Patch {
                            offset: pblk * bs,
                            data: PatchData::Zeros(bs),
                            kind: "journal",
                            detail: format!("JBD2 journal block {jblk} cleared"),
                        });
                    }
                    plan.journal_cleared = true;
                    plan.journal_blocks_scrubbed = (ring.end - ring.first) as usize;
                } else if let Some(ref h) = hist {
                    let checksummed = ring.features & 24 != 0;
                    let mut scrubbed_jblks = HashSet::new();
                    let itable_per_blk = fs.block_size / u32::from(fs.inode_size);

                    for tx in &h.journal.transactions {
                        let mut pos = tx.first_jblk;
                        let mut seen = BTreeSet::new();
                        loop {
                            if !seen.insert(pos) {
                                break;
                            }
                            let Ok(desc_phys) = jbd2::physical(&ring.map, pos) else {
                                break;
                            };
                            let Ok(mut desc) = vol.block(desc_phys) else {
                                break;
                            };
                            if be32(&desc, 0).ok() != Some(J_MAGIC)
                                || be32(&desc, J_SEQ).ok() != Some(tx.seq)
                            {
                                break;
                            }
                            match be32(&desc, J_KIND).ok() {
                                Some(1) => {
                                    let Ok(tags) = jbd2::descriptor_tags(ring.features, &desc)
                                    else {
                                        break;
                                    };
                                    let mut desc_dirty = false;
                                    for tag in tags {
                                        pos = ring.next(pos);
                                        if !seen.insert(pos) {
                                            break;
                                        }
                                        let Ok(data_phys) = jbd2::physical(&ring.map, pos) else {
                                            continue;
                                        };
                                        let Ok(raw_on_disk) = vol.block(data_phys) else {
                                            continue;
                                        };
                                        let escaped = tag.flags & 1 != 0;
                                        let mut work = raw_on_disk.clone();
                                        if escaped && work.len() >= 4 {
                                            work[..4].copy_from_slice(&J_MAGIC.to_be_bytes());
                                        }
                                        let mut copy_dirty = false;

                                        // Check if this journal copy is an inode table block.
                                        if let Some((&base, &first_ino)) =
                                            tables.range(..=tag.home).next_back()
                                            && tag.home - base < itable_len
                                        {
                                            let local =
                                                (tag.home - base) * u64::from(itable_per_blk);
                                            if local < u64::from(fs.inodes_per_group) {
                                                for slot in 0..itable_per_blk as usize {
                                                    let ino =
                                                        u64::from(first_ino) + local + slot as u64;
                                                    if ino > u64::from(fs.inodes) {
                                                        break;
                                                    }
                                                    let off = slot * inode_size;
                                                    let Some(slice) =
                                                        work.get(off..off + inode_size)
                                                    else {
                                                        break;
                                                    };
                                                    let generation =
                                                        le32(slice, I_GENERATION).unwrap_or(0);
                                                    let ino32 = ino as u32;
                                                    if matched_inode_gens
                                                        .contains(&(ino32, generation))
                                                        && !protected_inode_gens
                                                            .contains(&(ino32, generation))
                                                    {
                                                        work[off..off + inode_size].fill(0);
                                                        copy_dirty = true;
                                                    }
                                                }
                                            }
                                        }

                                        // Check if this journal copy is a directory block.
                                        let known_dir = dir_owners.get(&tag.home).copied();
                                        if (known_dir.is_some()
                                            || matched_name_blocks.contains_key(&tag.home)
                                            || dirent::typed_entries(
                                                &work,
                                                fs.block_size,
                                                fs.incompat & 2 != 0,
                                                fs.inodes,
                                            )
                                            .is_ok_and(|v| !v.is_empty()))
                                            && scrub_dir_block(
                                                &mut work,
                                                &fs,
                                                known_dir,
                                                &matched_entries,
                                                &protected_entries,
                                                patterns,
                                                &matched_only_inos,
                                            )
                                        {
                                            copy_dirty = true;
                                        }

                                        if copy_dirty {
                                            // Re-apply JBD2 escape before hashing and writing back.
                                            if escaped && work.len() >= 4 {
                                                work[..4].fill(0);
                                            }
                                            if checksummed {
                                                let sum = jbd2::journal_crc(
                                                    jbd2::journal_crc(
                                                        ring.seed,
                                                        &tx.seq.to_be_bytes(),
                                                    ),
                                                    &work,
                                                );
                                                if tag.sum_width == 4 {
                                                    desc[tag.sum_off..tag.sum_off + 4]
                                                        .copy_from_slice(&sum.to_be_bytes());
                                                } else {
                                                    desc[tag.sum_off..tag.sum_off + 2]
                                                        .copy_from_slice(
                                                            &(sum as u16).to_be_bytes(),
                                                        );
                                                }
                                                desc_dirty = true;
                                            }
                                            plan.patches.push(Patch {
                                                offset: data_phys * bs,
                                                data: PatchData::Bytes(work),
                                                kind: "journal",
                                                detail: format!(
                                                    "JBD2 seq {} jblk {pos} (home block {})",
                                                    tx.seq, tag.home
                                                ),
                                            });
                                            scrubbed_jblks.insert(pos);
                                        }
                                    }
                                    if desc_dirty && checksummed {
                                        let end = desc.len();
                                        desc[end - 4..end].fill(0);
                                        let sum = jbd2::journal_crc(ring.seed, &desc);
                                        desc[end - 4..end].copy_from_slice(&sum.to_be_bytes());
                                        plan.patches.push(Patch {
                                            offset: desc_phys * bs,
                                            data: PatchData::Bytes(desc),
                                            kind: "journal",
                                            detail: format!(
                                                "JBD2 seq {} descriptor checksum updated",
                                                tx.seq
                                            ),
                                        });
                                    }
                                }
                                Some(2) => break,
                                _ => {}
                            }
                            pos = ring.next(pos);
                        }
                    }

                    // Scrub matching entries in unattached journal directory blocks too.
                    for &(u_jblk, class) in &h.journal.unattached {
                        if class != "directory" {
                            continue;
                        }
                        if let Ok(pblk) = jbd2::physical(&ring.map, u_jblk)
                            && let Ok(mut buf) = vol.block(pblk)
                            && scrub_dir_block(
                                &mut buf,
                                &fs,
                                None,
                                &matched_entries,
                                &protected_entries,
                                patterns,
                                &matched_only_inos,
                            )
                        {
                            plan.patches.push(Patch {
                                offset: pblk * bs,
                                data: PatchData::Bytes(buf),
                                kind: "journal",
                                detail: format!("JBD2 unattached dir block {u_jblk}"),
                            });
                            scrubbed_jblks.insert(u_jblk);
                        }
                    }
                    plan.journal_blocks_scrubbed = scrubbed_jblks.len();
                }
            }
            Err(e) => {
                plan.warnings.push(format!(
                    "JOURNAL_UNAVAILABLE could not inspect JBD2 journal for scrubbing: {e}"
                ));
            }
        }
    }

    let _ = fs_ext::NameStatus::Verified; // Silence unused import lints if refactored.
    Ok(plan)
}
