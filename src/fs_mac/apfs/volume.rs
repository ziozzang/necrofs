//! High-level APFS container/volume reader with honest three-tier recovery evidence:
//! 1. **Snapshots** (`Engine::Snapshot`, confidence `"SNAPSHOT"`) — highest confidence.
//! 2. **Prior checkpoints** (`Engine::Checkpoint`, confidence `"CHECKPOINT"`) — high confidence.
//! 3. **Orphan leftover B-tree leaf nodes** (`Engine::Orphan`, confidence `"MAPPED_ORPHAN"`) —
//!    medium confidence, bounded scan of unallocated container blocks.
//!
//! Encrypted volumes are detected and refused honestly without guessing.
use super::{
    ContainerSuperblock, ObjHeader, VolumeSuperblock, decmpfs,
    fs_tree::{self, FsTreeData, Inode, SnapshotMeta},
    load_checkpoints,
    omap::{ObjectMap, parse_node},
    read_block, verify_fletcher64,
};
use crate::error::Result;
use crate::forensics;
use crate::fs_ext::{
    NameStatus, Run,
    history::{Engine, Event, Evidence},
    recovery::Candidate,
};
use crate::fs_mac::{Media, invalid, layout::apfs as L, layout::decmpfs as DL};
use crate::progress::Progress;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Write,
};

const MAX_OWNERS: usize = 8;

/// Honest message emitted whenever an encrypted APFS volume is encountered.
pub(crate) const ENCRYPTED_APFS_MSG: &str = "ENCRYPTED_APFS this APFS volume is encrypted and cannot be read. Password unlocking is not implemented in this version. Apple Silicon internal SSDs use hardware-bound encryption that cannot be decrypted offline when removed.";

/// One live file or folder for `inspect --live-tree`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveEntry {
    pub volume: String,
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Summary of one APFS volume inside the container.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct VolumeSummary {
    pub name: String,
    pub uuid: String,
    pub fs_index: u32,
    pub encrypted: bool,
    pub encryption_note: Option<&'static str>,
    pub snapshots: usize,
    pub live_files: usize,
    pub live_dirs: usize,
}

/// Internal plan for a recovered APFS file from a snapshot, prior checkpoint, or orphan node.
#[derive(Clone, Debug)]
struct Plan {
    volume_name: String,
    path: String,
    name: String,
    file_id: u64,
    private_id: u64,
    size: u64,
    atime: Option<i64>,
    mtime: Option<i64>,
    ctime: Option<i64>,
    crtime: Option<i64>,
    uid: u32,
    source_xid: u64,
    engine: Engine,
    confidence: &'static str,
    snap_name: Option<String>,
    is_prev_version: bool,
    /// When compressed via `com.apple.decmpfs`, store `(xattr, rsrc)` for decompression on stream.
    decmpfs_codec: Option<&'static str>,
    decmpfs_data: Option<(Vec<u8>, Option<Vec<u8>>)>,
    /// Physical extents `(logical_block, phys_block, len_blocks, sparse)`.
    runs: Vec<Run>,
    flags: Vec<String>,
    details: Vec<String>,
    /// True when the file's extent blocks belong to a live volume or snapshot (shared clone or
    /// reused by a live file).
    check_reuse: bool,
}

pub(crate) struct Container {
    pub latest: ContainerSuperblock,
    pub checkpoints: Vec<ContainerSuperblock>,
    pub volumes: Vec<VolumeSummary>,
    pub all_encrypted: bool,
    pub warnings: Vec<String>,
    /// Physical blocks owned by ANY current live volume's files/metadata -> owning live path.
    live_owners: HashMap<u64, String>,
    /// Every physical block referenced by the latest live checkpoint (so orphan scan skips live
    /// nodes and checks reuse honestly).
    live_blocks: BTreeSet<u64>,
    /// Live entries across all readable (unencrypted) volumes.
    live_entries: Vec<(String, Inode, String, FsTreeData, Vec<SnapshotMeta>)>,
    /// Extracted `com.apple.quarantine` xattrs `(path, deleted, bytes)` across live, snapshot,
    /// checkpoint, and orphan FS-trees.
    pub quarantine_xattrs: Vec<(String, bool, Vec<u8>)>,
    plans: Vec<Plan>,
    pub orphan_scan_limited: bool,
}

impl Container {
    /// Open an APFS container read-only, inspect all checkpoints, volumes, snapshots, and run a
    /// bounded orphan leaf scan on unallocated blocks.
    pub(crate) fn open(media: &mut impl Media, progress: &Progress) -> Result<Self> {
        Self::open_with_options(media, progress, true)
    }

    /// Open an APFS container, optionally skipping the orphan B-tree leaf node sweep (used by
    /// targeted `--only` scans).
    pub(crate) fn open_with_options(
        media: &mut impl Media,
        progress: &Progress,
        scan_orphans: bool,
    ) -> Result<Self> {
        let warnings = Vec::new();
        let checkpoints = load_checkpoints(media)?;
        let latest = checkpoints
            .first()
            .cloned()
            .ok_or_else(|| invalid("APFS container has no valid NXSB superblock"))?;
        let bs = latest.block_size;
        let bc = latest.block_count;

        let mut c = Self {
            latest: latest.clone(),
            checkpoints: checkpoints.clone(),
            volumes: Vec::new(),
            all_encrypted: false,
            warnings,
            live_owners: HashMap::new(),
            live_blocks: BTreeSet::new(),
            live_entries: Vec::new(),
            quarantine_xattrs: Vec::new(),
            plans: Vec::new(),
            orphan_scan_limited: false,
        };
        c.live_blocks.insert(0);
        for cp in &checkpoints {
            c.live_blocks.insert(cp.paddr);
        }

        // Load latest container omap and volumes.
        let latest_omap_res = ObjectMap::load(media, bs, bc, latest.omap_oid);
        let latest_omap = match latest_omap_res {
            Ok(om) => om,
            Err(e) => {
                c.warnings.push(format!(
                    "APFS_OMAP_UNREADABLE could not read container object map: {e}"
                ));
                ObjectMap::default()
            }
        };
        let mut encrypted_count = 0usize;
        let mut readable_count = 0usize;
        // Track live state per volume UUID for diffing snapshots, checkpoints, and orphan nodes.
        let mut live_file_ids: BTreeMap<String, BTreeMap<u64, u64>> = BTreeMap::new(); // vol_uuid -> (ino -> mod_time)
        let mut seen_candidate_keys: BTreeSet<(String, u64, u64)> = BTreeSet::new(); // (vol_name, file_id, source_xid)

        let mut phase = progress.phase("apfs_volumes", "Reading APFS volumes", 1)?;
        for &fs_oid in &latest.fs_oids {
            let Some(apsb_paddr) = latest_omap.resolve(fs_oid, latest.xid) else {
                continue;
            };
            c.live_blocks.insert(apsb_paddr);
            let Ok(raw) = read_block(media, bs, bc, apsb_paddr) else {
                continue;
            };
            let Some(apsb) = VolumeSuperblock::parse(&raw) else {
                continue;
            };
            if apsb.encrypted {
                encrypted_count += 1;
                let note = apsb.crypto_note();
                c.warnings.push(format!(
                    "ENCRYPTED_APFS volume '{}' ({}) cannot be read: {}. Password unlocking is not implemented; Apple Silicon internal SSDs are hardware-encrypted and cannot be decrypted offline when removed.",
                    apsb.name,
                    apsb.vol_uuid,
                    note.unwrap_or("encrypted")
                ));
                c.volumes.push(VolumeSummary {
                    name: apsb.name,
                    uuid: apsb.vol_uuid,
                    fs_index: apsb.fs_index,
                    encrypted: true,
                    encryption_note: note,
                    snapshots: apsb.num_snapshots as usize,
                    live_files: 0,
                    live_dirs: 0,
                });
                continue;
            }
            readable_count += 1;
            let vol_omap = ObjectMap::load(media, bs, bc, apsb.omap_oid).unwrap_or_default();
            c.live_blocks.insert(apsb.omap_oid);
            for e in &vol_omap.entries {
                c.live_blocks.insert(e.paddr);
            }
            let live_tree =
                FsTreeData::load(media, bs, bc, &vol_omap, apsb.root_tree_oid, apsb.xid)?;
            let paths = live_tree.build_paths();
            let mut file_map = BTreeMap::new();
            let mut live_files = 0usize;
            let mut live_dirs = 0usize;
            for inode in live_tree.inodes.values() {
                if inode.id == L::ROOT_DIR_INO_NUM {
                    continue;
                }
                if inode.is_dir() {
                    live_dirs += 1;
                } else if inode.is_file() {
                    live_files += 1;
                    file_map.insert(inode.id, inode.mod_time);
                    let path = live_tree.fallback_path(inode, &paths);
                    if let Some(exts) = live_tree.extents.get(&inode.private_id) {
                        for ext in exts {
                            let n_blks = ext.length.div_ceil(u64::from(bs));
                            if ext.phys_block != 0 && ext.phys_block < bc {
                                let end = ext.phys_block.saturating_add(n_blks).min(bc);
                                for b in ext.phys_block..end {
                                    c.live_blocks.insert(b);
                                    c.live_owners.entry(b).or_insert_with(|| path.clone());
                                }
                            }
                        }
                    }
                    if let Some(qbytes) = live_tree.get_xattr_bytes(
                        media,
                        bs,
                        bc,
                        inode.id,
                        "com.apple.quarantine",
                        16 * 1024,
                    ) {
                        c.quarantine_xattrs.push((path.clone(), false, qbytes));
                    }
                    c.live_entries.push((
                        apsb.name.clone(),
                        inode.clone(),
                        path,
                        live_tree.clone(),
                        Vec::new(),
                    ));
                }
            }
            live_file_ids.insert(apsb.vol_uuid.clone(), file_map);

            // Tier 1: Snapshots (highest confidence).
            let snaps = fs_tree::read_snapshots(media, bs, bc, apsb.snap_meta_tree_oid)?;
            let snap_count = snaps.len();
            for snap in &snaps {
                c.collect_snapshot_candidates(
                    media,
                    &apsb,
                    &vol_omap,
                    snap,
                    live_file_ids.get(&apsb.vol_uuid),
                    &mut seen_candidate_keys,
                )?;
            }

            c.volumes.push(VolumeSummary {
                name: apsb.name,
                uuid: apsb.vol_uuid,
                fs_index: apsb.fs_index,
                encrypted: false,
                encryption_note: None,
                snapshots: snap_count,
                live_files,
                live_dirs,
            });
        }
        phase.set(1)?;

        c.all_encrypted = readable_count == 0 && encrypted_count > 0;
        if c.all_encrypted {
            return Ok(c);
        }

        // Tier 2: Prior checkpoints (high confidence, equivalent to HFS+/Ext journal).
        if checkpoints.len() > 1 {
            let mut cp_phase = progress.phase(
                "apfs_checkpoints",
                "Scanning APFS checkpoints",
                (checkpoints.len() - 1) as u64,
            )?;
            for cp in checkpoints.iter().skip(1) {
                c.collect_checkpoint_candidates(
                    media,
                    cp,
                    &live_file_ids,
                    &mut seen_candidate_keys,
                )?;
                cp_phase.advance()?;
            }
        }

        // Tier 3: Bounded orphan scan of unallocated container blocks for leftover FS-tree leaf nodes.
        if scan_orphans {
            let mut orphan_phase =
                progress.phase("apfs_orphans", "Scanning leftover APFS nodes", 1)?;
            c.collect_orphan_candidates(media, &live_file_ids, &mut seen_candidate_keys)?;
            orphan_phase.set(1)?;
        }

        // Build live file plans across readable volumes so live and deleted files share one flow.
        let live_entries = c.live_entries.clone();
        for (vol_name, inode, path, tree, _) in &live_entries {
            if let Some(plan) = c.build_plan(
                media,
                vol_name,
                inode,
                path,
                tree,
                0,
                Engine::Live,
                "LIVE",
                None,
                false,
                false,
            ) {
                c.plans.push(plan);
            }
        }

        Ok(c)
    }

    fn collect_snapshot_candidates(
        &mut self,
        media: &mut impl Media,
        apsb: &VolumeSuperblock,
        vol_omap: &ObjectMap,
        snap: &SnapshotMeta,
        live_files: Option<&BTreeMap<u64, u64>>,
        seen: &mut BTreeSet<(String, u64, u64)>,
    ) -> Result<()> {
        let bs = self.latest.block_size;
        let bc = self.latest.block_count;
        // Snapshot superblock can be stored physically at `snap.sblock_oid` or resolved via omap.
        let sblock_paddr = if snap.sblock_oid < bc {
            snap.sblock_oid
        } else if let Some(p) = vol_omap.resolve(snap.sblock_oid, snap.xid) {
            p
        } else {
            return Ok(());
        };
        let Ok(raw) = read_block(media, bs, bc, sblock_paddr) else {
            return Ok(());
        };
        let Some(snap_apsb) = VolumeSuperblock::parse(&raw) else {
            return Ok(());
        };
        let snap_omap = if snap_apsb.omap_oid != apsb.omap_oid {
            ObjectMap::load(media, bs, bc, snap_apsb.omap_oid).unwrap_or_else(|_| vol_omap.clone())
        } else {
            vol_omap.clone()
        };
        let snap_tree =
            FsTreeData::load(media, bs, bc, &snap_omap, snap_apsb.root_tree_oid, snap.xid)?;
        let paths = snap_tree.build_paths();
        for inode in snap_tree.inodes.values() {
            if !inode.is_file() || inode.id == L::ROOT_DIR_INO_NUM {
                continue;
            }
            let (is_prev, skip) = match live_files.and_then(|m| m.get(&inode.id)) {
                None => (false, false),
                Some(&live_mtime) if live_mtime != inode.mod_time => (true, false),
                Some(_) => (false, true),
            };
            if skip || !seen.insert((apsb.name.clone(), inode.id, snap.xid)) {
                continue;
            }
            let path = snap_tree.fallback_path(inode, &paths);
            if let Some(qbytes) = snap_tree.get_xattr_bytes(
                media,
                bs,
                bc,
                inode.id,
                "com.apple.quarantine",
                16 * 1024,
            ) {
                self.quarantine_xattrs.push((path.clone(), true, qbytes));
            }
            if let Some(plan) = self.build_plan(
                media,
                &apsb.name,
                inode,
                &path,
                &snap_tree,
                snap.xid,
                Engine::Snapshot,
                "SNAPSHOT",
                Some(snap.name.clone()),
                is_prev,
                false, // Snapshot extents are pinned by CoW reference counts.
            ) {
                self.plans.push(plan);
            }
        }
        Ok(())
    }

    fn collect_checkpoint_candidates(
        &mut self,
        media: &mut impl Media,
        cp: &ContainerSuperblock,
        live_file_ids: &BTreeMap<String, BTreeMap<u64, u64>>,
        seen: &mut BTreeSet<(String, u64, u64)>,
    ) -> Result<()> {
        let bs = cp.block_size;
        let bc = cp.block_count;
        let Ok(cp_omap) = ObjectMap::load(media, bs, bc, cp.omap_oid) else {
            return Ok(());
        };
        for &fs_oid in &cp.fs_oids {
            let Some(apsb_paddr) = cp_omap.resolve(fs_oid, cp.xid) else {
                continue;
            };
            let Ok(raw) = read_block(media, bs, bc, apsb_paddr) else {
                continue;
            };
            let Some(apsb) = VolumeSuperblock::parse(&raw) else {
                continue;
            };
            if apsb.encrypted {
                continue;
            }
            let Ok(vol_omap) = ObjectMap::load(media, bs, bc, apsb.omap_oid) else {
                continue;
            };
            let cp_tree = FsTreeData::load(media, bs, bc, &vol_omap, apsb.root_tree_oid, cp.xid)?;
            let paths = cp_tree.build_paths();
            let live_files = live_file_ids.get(&apsb.vol_uuid);
            for inode in cp_tree.inodes.values() {
                if !inode.is_file() || inode.id == L::ROOT_DIR_INO_NUM {
                    continue;
                }
                let (is_prev, skip) = match live_files.and_then(|m| m.get(&inode.id)) {
                    None => (false, false),
                    Some(&live_mtime) if live_mtime != inode.mod_time => (true, false),
                    Some(_) => (false, true),
                };
                if skip {
                    continue;
                }
                // Avoid emitting duplicate entries for the same file if already found by snapshot
                // or a newer prior checkpoint.
                if seen
                    .iter()
                    .any(|(v, id, _)| v == &apsb.name && *id == inode.id)
                {
                    continue;
                }
                seen.insert((apsb.name.clone(), inode.id, cp.xid));
                let path = cp_tree.fallback_path(inode, &paths);
                if let Some(qbytes) = cp_tree.get_xattr_bytes(
                    media,
                    bs,
                    bc,
                    inode.id,
                    "com.apple.quarantine",
                    16 * 1024,
                ) {
                    self.quarantine_xattrs.push((path.clone(), true, qbytes));
                }
                if let Some(plan) = self.build_plan(
                    media,
                    &apsb.name,
                    inode,
                    &path,
                    &cp_tree,
                    cp.xid,
                    Engine::Checkpoint,
                    "CHECKPOINT",
                    None,
                    is_prev,
                    true,
                ) {
                    self.plans.push(plan);
                }
            }
        }
        Ok(())
    }

    fn collect_orphan_candidates(
        &mut self,
        media: &mut impl Media,
        live_file_ids: &BTreeMap<String, BTreeMap<u64, u64>>,
        seen: &mut BTreeSet<(String, u64, u64)>,
    ) -> Result<()> {
        let bs = self.latest.block_size;
        let bc = self.latest.block_count;
        let scan_limit = bc.min(L::MAX_ORPHAN_SCAN_BLOCKS);
        if bc > scan_limit {
            self.orphan_scan_limited = true;
        }
        let all_live_ids: BTreeSet<u64> = live_file_ids
            .values()
            .flat_map(|m| m.keys().copied())
            .collect();
        let all_seen_ids: BTreeSet<u64> = seen.iter().map(|(_, id, _)| *id).collect();
        let default_vol = self
            .volumes
            .iter()
            .find(|v| !v.encrypted)
            .map(|v| v.name.clone())
            .unwrap_or_else(|| "apfs".into());

        // Aggregate valid leftover FS-tree leaf nodes (Fletcher-64 verified, not in live_blocks).
        let mut orphan_tree = FsTreeData::default();
        let mut best_xid_by_ino: BTreeMap<u64, u64> = BTreeMap::new();
        for paddr in 0..scan_limit {
            if self.live_blocks.contains(&paddr) {
                continue;
            }
            let Ok(raw) = read_block(media, bs, bc, paddr) else {
                continue;
            };
            if !verify_fletcher64(&raw) {
                continue;
            }
            let Some(hdr) = ObjHeader::parse(&raw) else {
                continue;
            };
            if hdr.obj_type != L::OBJ_TYPE_BTREE_NODE && hdr.obj_type != L::OBJ_TYPE_BTREE {
                continue;
            }
            let Ok(node) = parse_node(&raw, 0, 0) else {
                continue;
            };
            if !node.is_leaf() {
                continue;
            }
            // Quick sanity: must contain at least one APFS FS-tree record (inode/drec/extent).
            let local = FsTreeData::from_entries(&node.entries);
            if local.inodes.is_empty() && local.dirents.is_empty() && local.extents.is_empty() {
                continue;
            }
            for (ino, inode) in local.inodes {
                if !all_live_ids.contains(&ino) && !all_seen_ids.contains(&ino) {
                    let prev_xid = best_xid_by_ino.get(&ino).copied().unwrap_or(0);
                    if hdr.xid >= prev_xid {
                        best_xid_by_ino.insert(ino, hdr.xid);
                        orphan_tree.inodes.insert(ino, inode);
                    }
                }
            }
            orphan_tree.dirents.extend(local.dirents);
            for (k, v) in local.extents {
                orphan_tree.extents.entry(k).or_default().extend(v);
            }
            for (k, v) in local.xattrs {
                orphan_tree.xattrs.entry(k).or_insert(v);
            }
        }
        for exts in orphan_tree.extents.values_mut() {
            exts.sort_by_key(|e| e.logical_addr);
        }
        let paths = orphan_tree.build_paths();
        for inode in orphan_tree.inodes.values() {
            if !inode.is_file() || inode.id == L::ROOT_DIR_INO_NUM {
                continue;
            }
            let xid = best_xid_by_ino.get(&inode.id).copied().unwrap_or(0);
            if !seen.insert((default_vol.clone(), inode.id, xid)) {
                continue;
            }
            let path = orphan_tree.fallback_path(inode, &paths);
            if let Some(qbytes) = orphan_tree.get_xattr_bytes(
                media,
                bs,
                bc,
                inode.id,
                "com.apple.quarantine",
                16 * 1024,
            ) {
                self.quarantine_xattrs.push((path.clone(), true, qbytes));
            }
            if let Some(plan) = self.build_plan(
                media,
                &default_vol,
                inode,
                &path,
                &orphan_tree,
                xid,
                Engine::Orphan,
                "MAPPED_ORPHAN",
                None,
                false,
                true,
            ) {
                self.plans.push(plan);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_plan(
        &self,
        media: &mut impl Media,
        vol_name: &str,
        inode: &Inode,
        path: &str,
        tree: &FsTreeData,
        source_xid: u64,
        engine: Engine,
        confidence: &'static str,
        snap_name: Option<String>,
        is_prev_version: bool,
        check_reuse: bool,
    ) -> Option<Plan> {
        let bs = u64::from(self.latest.block_size);
        let bc = self.latest.block_count;
        let name = path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("unnamed")
            .to_owned();
        let mut flags = Vec::new();
        let mut details = Vec::new();
        match engine {
            Engine::Live => {
                details.push(format!(
                    "APFS live file in volume '{vol_name}' (inode {})",
                    inode.id
                ));
            }
            Engine::Snapshot => {
                details.push(format!(
                    "APFS snapshot '{}' (xid {source_xid}) in volume '{vol_name}'",
                    snap_name.as_deref().unwrap_or("unnamed")
                ));
                flags.push("SNAPSHOT_VERIFIED".into());
            }
            Engine::Checkpoint => {
                details.push(format!(
                    "APFS prior checkpoint (xid {source_xid}) in volume '{vol_name}'"
                ));
            }
            _ => {
                details.push(format!(
                    "APFS leftover unallocated B-tree leaf node (xid {source_xid}) in volume '{vol_name}'"
                ));
                flags.push("LOW_CONFIDENCE".into());
            }
        }

        // Handle transparent compression (`com.apple.decmpfs`).
        let mut decmpfs_codec = None;
        let mut decmpfs_data = None;
        if let Some(xattr) = tree.get_xattr_bytes(
            media,
            self.latest.block_size,
            bc,
            inode.id,
            DL::XATTR_DECMPFS,
            DL::MAX_RSRC_BYTES,
        ) && let Some(hdr) = decmpfs::Header::parse(&xattr)
        {
            decmpfs_codec = Some(hdr.codec_name());
            flags.push(format!("DECMPFS_{}", hdr.codec_name().to_ascii_uppercase()));
            details.push(format!(
                "transparently compressed via com.apple.decmpfs (type {}, {})",
                hdr.compression_type,
                hdr.codec_name()
            ));
            let rsrc = if hdr.uses_resource_fork() {
                tree.get_xattr_bytes(
                    media,
                    self.latest.block_size,
                    bc,
                    inode.id,
                    DL::XATTR_RSRC,
                    DL::MAX_RSRC_BYTES,
                )
            } else {
                None
            };
            decmpfs_data = Some((xattr, rsrc));
        }

        let mut runs = Vec::new();
        let mut size = inode.logical_size();
        if let Some((ref x, _)) = decmpfs_data
            && let Some(h) = decmpfs::Header::parse(x)
        {
            size = h.uncompressed_size;
        }
        if decmpfs_data.is_none() {
            if size > bc.saturating_mul(bs) {
                return None;
            }
            if let Some(exts) = tree.extents.get(&inode.private_id) {
                for ext in exts {
                    if ext.length == 0 {
                        continue;
                    }
                    let l_blk = ext.logical_addr / bs;
                    let n_blks = ext.length.div_ceil(bs);
                    if ext.phys_block == 0 {
                        runs.push(Run {
                            logical: l_blk,
                            physical: 0,
                            length: n_blks,
                            unwritten: true,
                        });
                        continue;
                    }
                    if ext.phys_block >= bc || ext.phys_block.saturating_add(n_blks) > bc {
                        flags.push("RUN_PAST_VOLUME_END".into());
                        continue;
                    }
                    // Check whether extent overlaps a live file's blocks (clone / reuse).
                    let is_shared = (ext.phys_block..ext.phys_block.saturating_add(n_blks))
                        .any(|b| self.live_owners.contains_key(&b));
                    if is_shared && !check_reuse && !flags.iter().any(|f| f == "CLONED_EXTENT") {
                        flags.push("CLONED_EXTENT".into());
                    }
                    runs.push(Run {
                        logical: l_blk,
                        physical: ext.phys_block,
                        length: n_blks,
                        unwritten: false,
                    });
                }
            }
        }
        runs.sort_by_key(|r| r.logical);

        let full_path = if self.volumes.iter().filter(|v| !v.encrypted).count() > 1 {
            format!("/{}{}", crate::fs_mac::sanitize_component(vol_name), path)
        } else {
            path.to_owned()
        };
        Some(Plan {
            volume_name: vol_name.to_owned(),
            path: full_path,
            name,
            file_id: inode.id,
            private_id: inode.private_id,
            size,
            atime: inode.atime_unix(),
            mtime: inode.mtime_unix(),
            ctime: inode.ctime_unix(),
            crtime: inode.crtime_unix(),
            uid: inode.owner,
            source_xid,
            engine,
            confidence,
            snap_name,
            is_prev_version,
            decmpfs_codec,
            decmpfs_data,
            runs,
            flags,
            details,
            check_reuse,
        })
    }

    /// Build candidate rows matching `only` (all rows when `only` is empty), avoiding reads of
    /// non-matching files.
    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let plans: Vec<&Plan> = self
            .plans
            .iter()
            .filter(|p| crate::match_path::only_matches(only, &p.path, false))
            .collect();
        let mut phase = progress.phase(
            "apfs_candidates",
            "Checking APFS candidates",
            plans.len() as u64,
        )?;
        progress.found(plans.len());
        let mut rows = Vec::with_capacity(plans.len());
        for p in plans {
            let is_live = p.engine == Engine::Live;
            let event = Event {
                attributes: None,
                ino: u32::try_from(p.file_id).ok(),
                generation: u32::try_from(p.source_xid & 0xFFFF_FFFF).ok(),
                size: p.size,
                atime: p.atime,
                mtime: p.mtime,
                ctime: p.ctime,
                crtime: p.crtime,
                uid: Some(p.uid),
                deleted_at: None,
                deleted_seq: (!is_live)
                    .then(|| u32::try_from(p.source_xid & 0xFFFF_FFFF).ok())
                    .flatten(),
                commit_time: None,
                name: p.name.clone(),
                path: p.path.clone(),
                name_evidence: vec![p.path.clone()],
                runs: p.runs.clone(),
                kind: if is_live {
                    "LIVE"
                } else if p.is_prev_version {
                    "PREV_VERSION"
                } else {
                    "DELETED"
                }
                .into(),
                status: if is_live { "LIVE" } else { "UNVERIFIED" }.into(),
                trusted: matches!(
                    p.engine,
                    Engine::Live | Engine::Snapshot | Engine::Checkpoint
                ),
                evidence: Evidence {
                    engine: p.engine,
                    name_status: if matches!(
                        p.engine,
                        Engine::Live | Engine::Snapshot | Engine::Checkpoint
                    ) {
                        NameStatus::Verified
                    } else {
                        NameStatus::Estimated
                    },
                    git_oid: None,
                    name_hypotheses: Vec::new(),
                    duplicate_group: None,
                    orphan_map: None,
                    confidence: p.confidence.into(),
                    flags: p.flags.clone(),
                    size_known: true,
                    size_exact: true,
                    variables: Vec::new(),
                    details: p.details.clone(),
                    reused_by: Vec::new(),
                },
            };
            let c = self.stream_plan(media, p, event, &mut progress.watch(std::io::sink()))?;
            let _ = (&p.volume_name, p.private_id, &p.snap_name, p.decmpfs_codec);
            rows.push(c);
            phase.advance()?;
        }
        Ok(rows)
    }

    /// Stream one candidate matching an existing catalog `Event` (used by `dump` and TUI preview).
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        if let Some(plan) = self.plans.iter().find(|p| {
            p.path == event.path
                && p.size == event.size
                && p.engine == event.evidence.engine
                && (event.ino.is_none() || u32::try_from(p.file_id).ok() == event.ino)
        }) {
            return self.stream_plan(media, plan, event, out);
        }
        // Fallback: stream straight from the runs recorded in the catalog event.
        self.stream_raw_runs(media, event, false, out)
    }

    fn stream_plan(
        &self,
        media: &mut impl Media,
        plan: &Plan,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let is_live = event.is_live();
        if let Some((ref xattr, ref rsrc)) = plan.decmpfs_data {
            match decmpfs::decompress(xattr, rsrc.as_deref()) {
                Ok(bytes) => {
                    let nonzero = bytes.iter().any(|&b| b != 0);
                    let mut hash = forensics::hashes::MultiHasher::new();
                    hash.update(&bytes);
                    out.write_all(&bytes)?;
                    event.status = if is_live {
                        if media.impaired() { "PARTIAL" } else { "LIVE" }
                    } else if media.impaired() {
                        "UNVERIFIED"
                    } else if !nonzero && !bytes.is_empty() {
                        "TRIMMED_SUSPECT"
                    } else if matches!(plan.engine, Engine::Snapshot | Engine::Checkpoint) {
                        "VERIFIED"
                    } else {
                        "UNVERIFIED"
                    }
                    .into();
                    let digests = hash.finalize();
                    let mut candidate = Candidate {
                        event,
                        free_block_ratio: if is_live { 0.0 } else { 1.0 },
                        damaged_ranges: Vec::new(),
                        content_sha256: digests.sha256.clone(),
                        content_sha1: None,
                        content_md5: None,
                        entropy: None,
                        mime: None,
                        yara_matches: Vec::new(),
                    };
                    forensics::enrich_candidate(&mut candidate, digests);
                    return Ok(candidate);
                }
                Err(e) => {
                    event.evidence.flags.push("DECMPFS_DECODE_FAILED".into());
                    event
                        .evidence
                        .details
                        .push(format!("decmpfs decompression failed: {e}"));
                    let size = event.size;
                    event.status = if is_live { "PARTIAL" } else { "UNVERIFIED" }.into();
                    return Ok(Candidate {
                        event,
                        free_block_ratio: 0.0,
                        damaged_ranges: vec![[0, size]],
                        content_sha256: format!("{:x}", Sha256::digest([])),
                        content_sha1: None,
                        content_md5: None,
                        entropy: None,
                        mime: None,
                        yara_matches: Vec::new(),
                    });
                }
            }
        }
        self.stream_raw_runs(media, event, plan.check_reuse, out)
    }

    fn stream_raw_runs(
        &self,
        media: &mut impl Media,
        mut event: Event,
        check_reuse: bool,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let bs = u64::from(self.latest.block_size);
        let bc = self.latest.block_count;
        let total_blocks = event.size.div_ceil(bs);
        if total_blocks > bc {
            return Err(invalid("APFS candidate size exceeds container size"));
        }
        let mut hash = forensics::hashes::MultiHasher::new();
        let mut damage: Vec<[u64; 2]> = Vec::new();
        let mut reused_by: Vec<String> = Vec::new();
        let mut nonzero = false;
        let mut free_blocks = 0u64;
        let mut mapped_blocks = 0u64;
        let mut pos = 0u64;
        let mut buf = Vec::new();
        let mut runs = event.runs.iter().peekable();

        for l in 0..total_blocks {
            while runs
                .peek()
                .is_some_and(|r| r.logical.saturating_add(r.length) <= l)
            {
                runs.next();
            }
            let take = (event.size - l * bs).min(bs);
            let take_usize =
                usize::try_from(take).map_err(|_| invalid("APFS block size overflow"))?;
            mapped_blocks += 1;
            let cur = runs.peek().filter(|r| r.logical <= l);
            let (read_paddr, is_sparse, is_damaged) = match cur {
                Some(r) if r.unwritten => (None, true, false),
                Some(r) => {
                    let pbn = r.physical.saturating_add(l - r.logical);
                    if pbn >= bc {
                        (None, false, true)
                    } else if check_reuse {
                        if let Some(owner) = self.live_owners.get(&pbn) {
                            if !reused_by.contains(owner) && reused_by.len() < MAX_OWNERS {
                                reused_by.push(owner.clone());
                            }
                            (None, false, true)
                        } else {
                            free_blocks += 1;
                            (Some(pbn), false, false)
                        }
                    } else {
                        free_blocks += 1;
                        (Some(pbn), false, false)
                    }
                }
                None => (None, true, false),
            };
            if is_damaged {
                match damage.last_mut() {
                    Some(last) if last[1] == pos => last[1] = pos + take,
                    _ => damage.push([pos, pos + take]),
                }
            }
            match read_paddr {
                Some(pbn) => {
                    buf.resize(take_usize, 0);
                    let off = pbn
                        .checked_mul(bs)
                        .ok_or_else(|| invalid("APFS read offset overflow"))?;
                    media.read(off, &mut buf)?;
                    nonzero |= buf.iter().any(|&b| b != 0);
                    hash.update(&buf);
                    out.write_all(&buf)?;
                }
                None => {
                    let _ = is_sparse;
                    let zeros = vec![0u8; take_usize];
                    hash.update(&zeros);
                    out.write_all(&zeros)?;
                }
            }
            pos += take;
        }
        if !reused_by.is_empty() {
            if !event
                .evidence
                .flags
                .iter()
                .any(|f| f == "REUSED_BY_LIVE_FILE")
            {
                event.evidence.flags.push("REUSED_BY_LIVE_FILE".into());
            }
            event.evidence.reused_by = reused_by;
        }

        let is_live = event.is_live();
        let past_end = event
            .evidence
            .flags
            .iter()
            .any(|f| f == "RUN_PAST_VOLUME_END");
        event.status = if is_live {
            if !damage.is_empty() || media.impaired() || past_end {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if !damage.is_empty() {
            "PARTIAL"
        } else if media.impaired() {
            "UNVERIFIED"
        } else if !nonzero && event.size > 0 {
            "TRIMMED_SUSPECT"
        } else if matches!(event.evidence.engine, Engine::Snapshot | Engine::Checkpoint) {
            "VERIFIED"
        } else {
            // Leftover orphan B-tree nodes never earn VERIFIED.
            "UNVERIFIED"
        }
        .into();

        let digests = hash.finalize();
        let mut candidate = Candidate {
            event,
            free_block_ratio: if is_live || mapped_blocks == 0 {
                0.0
            } else {
                free_blocks as f64 / mapped_blocks as f64
            },
            damaged_ranges: damage,
            content_sha256: digests.sha256.clone(),
            content_sha1: None,
            content_md5: None,
            entropy: None,
            mime: None,
            yara_matches: Vec::new(),
        };
        forensics::enrich_candidate(&mut candidate, digests);
        Ok(candidate)
    }

    /// List live files across all unencrypted volumes (decompressing `com.apple.decmpfs` files
    /// when hashing).
    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::new();
        let bs = self.latest.block_size;
        let bc = self.latest.block_count;
        for (vol_name, inode, path, tree, _) in &self.live_entries {
            if let Some(xattr) = tree.get_xattr_bytes(
                media,
                bs,
                bc,
                inode.id,
                DL::XATTR_DECMPFS,
                DL::MAX_RSRC_BYTES,
            ) && let Some(hdr) = decmpfs::Header::parse(&xattr)
            {
                let rsrc = if hdr.uses_resource_fork() {
                    tree.get_xattr_bytes(
                        media,
                        bs,
                        bc,
                        inode.id,
                        DL::XATTR_RSRC,
                        DL::MAX_RSRC_BYTES,
                    )
                } else {
                    None
                };
                match decmpfs::decompress(&xattr, rsrc.as_deref()) {
                    Ok(bytes) => {
                        out.push(LiveEntry {
                            volume: vol_name.clone(),
                            path: path.clone(),
                            kind: "file",
                            size: bytes.len() as u64,
                            sha256: Some(format!("{:x}", Sha256::digest(&bytes))),
                            compressed: Some(hdr.codec_name()),
                            problem: None,
                        });
                        continue;
                    }
                    Err(e) => {
                        out.push(LiveEntry {
                            volume: vol_name.clone(),
                            path: path.clone(),
                            kind: "file",
                            size: hdr.uncompressed_size,
                            sha256: None,
                            compressed: Some(hdr.codec_name()),
                            problem: Some(e.to_string()),
                        });
                        continue;
                    }
                }
            }
            let size = inode.logical_size();
            match tree.read_stream(media, bs, bc, inode.private_id, size, DL::MAX_OUTPUT_BYTES) {
                Some(bytes) => out.push(LiveEntry {
                    volume: vol_name.clone(),
                    path: path.clone(),
                    kind: "file",
                    size,
                    sha256: Some(format!("{:x}", Sha256::digest(&bytes))),
                    compressed: None,
                    problem: None,
                }),
                None => out.push(LiveEntry {
                    volume: vol_name.clone(),
                    path: path.clone(),
                    kind: "file",
                    size,
                    sha256: None,
                    compressed: None,
                    problem: Some("APFS_EXTENT_UNREADABLE".into()),
                }),
            }
        }
        out.sort_by(|a, b| (&a.volume, &a.path).cmp(&(&b.volume, &b.path)));
        Ok(out)
    }

    /// JSON metadata report for `inspect`.
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "filesystem": "apfs",
            "container_uuid": self.latest.uuid,
            "block_size": self.latest.block_size,
            "block_count": self.latest.block_count,
            "latest_xid": self.latest.xid,
            "checkpoints_found": self.checkpoints.len(),
            "volumes": self.volumes,
            "encrypted": self.all_encrypted,
            "journal": false,
            "deleted_candidates": self.plans.iter().filter(|p| p.engine != Engine::Live).count(),
            "orphan_scan_limited": self.orphan_scan_limited,
        })
    }
}
