//! High-level read-only Btrfs volume reader with subvolume/snapshot enumeration,
//! reflink/clone detection, transparent decompression, full MACB timestamps, and bounded
//! orphan CoW leaf recovery.
//!
//! Evidence tiers:
//! 1. Live files in active subvolumes (`Engine::Live`, confidence `"LIVE"`).
//! 2. Files preserved in snapshots but deleted/modified in the active subvolume
//!    (`Engine::Snapshot`, confidence `"SNAPSHOT"`).
//! 3. Older-generation unreferenced CoW leaf records (`Engine::Orphan`, confidence
//!    `"MAPPED_ORPHAN"`, never marked `VERIFIED`).

use super::{
    Media,
    btree::{self, DiskKey, WalkIssue},
    chunk::{ChunkMap, MapResult},
    invalid, layout as L, sanitize_component,
    superblock::{CsumResult, Superblock, load_best},
};
use crate::{
    error::Result,
    forensics,
    fs_ext::{
        NameStatus, Run,
        attributes::{Attributes, Stamp},
        history::{Engine, Event, Evidence},
        recovery::Candidate,
    },
    progress::Progress,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    io::Write,
};

/// Parsed `btrfs_inode_item` (160 bytes).
#[derive(Clone, Debug)]
pub(crate) struct InodeItem {
    pub ino: u64,
    pub generation: u64,
    pub transid: u64,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub atime: (i64, u32),
    pub ctime: (i64, u32),
    pub mtime: (i64, u32),
    pub otime: (i64, u32),
}

impl InodeItem {
    pub(crate) fn parse(ino: u64, data: &[u8]) -> Option<Self> {
        if data.len() < L::INODE_ITEM_SIZE {
            return None;
        }
        Some(Self {
            ino,
            generation: L::le64(data, L::INODE_GENERATION)?,
            transid: L::le64(data, L::INODE_TRANSID)?,
            size: L::le64(data, L::INODE_SIZE)?,
            uid: L::le32(data, L::INODE_UID)?,
            gid: L::le32(data, L::INODE_GID)?,
            mode: L::le32(data, L::INODE_MODE)?,
            atime: L::read_timespec(data, L::INODE_ATIME)?,
            ctime: L::read_timespec(data, L::INODE_CTIME)?,
            mtime: L::read_timespec(data, L::INODE_MTIME)?,
            otime: L::read_timespec(data, L::INODE_OTIME)?,
        })
    }

    pub(crate) fn is_file(&self) -> bool {
        (self.mode & 0o17_0000) == 0o10_0000
    }

    pub(crate) fn is_dir(&self) -> bool {
        (self.mode & 0o17_0000) == 0o04_0000
    }

    fn attributes(&self) -> Attributes {
        let stamp = |(sec, nsec): (i64, u32)| Stamp {
            seconds_low: sec as u32,
            extra: nsec << 2,
        };
        Attributes {
            mode: (self.mode & 0xFFFF) as u16,
            uid: self.uid,
            gid: self.gid,
            atime: stamp(self.atime),
            mtime: stamp(self.mtime),
            ctime: stamp(self.ctime),
            crtime: Some(stamp(self.otime)),
        }
    }
}

/// Parsed `btrfs_dir_item` entry (from `DIR_ITEM` 84 or `DIR_INDEX` 96).
#[derive(Clone, Debug)]
pub(crate) struct DirEntry {
    pub parent_ino: u64,
    pub target_key: DiskKey,
    pub name: String,
    pub file_type: u8,
}

/// Parsed `XATTR_ITEM` (24) entry.
#[derive(Clone, Debug)]
pub(crate) struct XattrEntry {
    pub name: String,
    #[allow(dead_code)]
    pub value: Vec<u8>,
}

/// Parsed `EXTENT_DATA` (108) item.
#[derive(Clone, Debug)]
pub(crate) struct FileExtent {
    pub logical_offset: u64,
    #[allow(dead_code)]
    pub generation: u64,
    pub ram_bytes: u64,
    pub compression: u8,
    pub encryption: u8,
    pub extent_type: u8,
    pub disk_bytenr: u64,
    pub disk_num_bytes: u64,
    pub extent_offset: u64,
    pub num_bytes: u64,
    pub inline_data: Option<Vec<u8>>,
}

impl FileExtent {
    pub(crate) fn parse(logical_offset: u64, data: &[u8]) -> Option<Self> {
        if data.len() < L::EXTENT_INLINE_HDR_SIZE {
            return None;
        }
        let generation = L::le64(data, L::EXT_GENERATION)?;
        let ram_bytes = L::le64(data, L::EXT_RAM_BYTES)?;
        let compression = data[L::EXT_COMPRESSION];
        let encryption = data[L::EXT_ENCRYPTION];
        let extent_type = data[L::EXT_TYPE];
        if extent_type == L::EXTENT_TYPE_INLINE {
            return Some(Self {
                logical_offset,
                generation,
                ram_bytes,
                compression,
                encryption,
                extent_type,
                disk_bytenr: 0,
                disk_num_bytes: 0,
                extent_offset: 0,
                num_bytes: ram_bytes,
                inline_data: Some(data[L::EXTENT_INLINE_HDR_SIZE..].to_vec()),
            });
        }
        if data.len() < L::EXTENT_REG_HDR_SIZE {
            return None;
        }
        Some(Self {
            logical_offset,
            generation,
            ram_bytes,
            compression,
            encryption,
            extent_type,
            disk_bytenr: L::le64(data, L::EXT_DISK_BYTENR)?,
            disk_num_bytes: L::le64(data, L::EXT_DISK_NUM_BYTES)?,
            extent_offset: L::le64(data, L::EXT_OFFSET)?,
            num_bytes: L::le64(data, L::EXT_NUM_BYTES)?,
            inline_data: None,
        })
    }

    pub(crate) fn codec_name(&self) -> Option<&'static str> {
        match self.compression {
            L::COMPRESS_ZLIB => Some("zlib"),
            L::COMPRESS_LZO => Some("lzo"),
            L::COMPRESS_ZSTD => Some("zstd"),
            _ => None,
        }
    }
}

/// Summary of one Btrfs subvolume or snapshot parsed from `ROOT_ITEM` + `ROOT_REF`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct SubvolumeInfo {
    pub id: u64,
    pub name: String,
    pub parent_id: Option<u64>,
    pub root_dirid: u64,
    pub bytenr: u64,
    pub level: u8,
    pub generation: u64,
    pub flags: u64,
    pub uuid: String,
    pub parent_uuid: Option<String>,
    pub is_snapshot: bool,
    pub is_readonly: bool,
    pub live_files: usize,
    pub live_dirs: usize,
}

/// Parsed contents of one FS tree (subvolume, snapshot, or aggregated orphan leaves).
#[derive(Clone, Debug, Default)]
pub(crate) struct FsTree {
    pub inodes: BTreeMap<u64, InodeItem>,
    pub dirents: Vec<DirEntry>,
    pub extents: BTreeMap<u64, Vec<FileExtent>>,
    pub xattrs: BTreeMap<u64, Vec<XattrEntry>>,
}

impl FsTree {
    fn ingest_item(&mut self, key: DiskKey, data: &[u8]) {
        match key.key_type {
            L::KEY_INODE_ITEM => {
                if let Some(inode) = InodeItem::parse(key.objectid, data) {
                    self.inodes.insert(key.objectid, inode);
                }
            }
            L::KEY_DIR_ITEM | L::KEY_DIR_INDEX => {
                let mut pos = 0usize;
                while pos + L::DIR_ITEM_HDR_SIZE <= data.len() {
                    let Ok(target_key) = btree::parse_key(&data[pos + L::DIR_ITEM_LOCATION..])
                    else {
                        break;
                    };
                    let data_len = L::le16(data, pos + L::DIR_ITEM_DATA_LEN).unwrap_or(0) as usize;
                    let name_len = L::le16(data, pos + L::DIR_ITEM_NAME_LEN).unwrap_or(0) as usize;
                    let file_type = data[pos + L::DIR_ITEM_TYPE];
                    let name_start = pos + L::DIR_ITEM_HDR_SIZE;
                    let Some(name_end) = name_start.checked_add(name_len) else {
                        break;
                    };
                    let Some(next) = name_end.checked_add(data_len) else {
                        break;
                    };
                    if next > data.len() {
                        break;
                    }
                    let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
                    let dup = self.dirents.iter().any(|d| {
                        d.parent_ino == key.objectid
                            && d.target_key.objectid == target_key.objectid
                            && d.name == name
                    });
                    if !dup && name != "." && name != ".." && !name.is_empty() {
                        self.dirents.push(DirEntry {
                            parent_ino: key.objectid,
                            target_key,
                            name,
                            file_type,
                        });
                    }
                    pos = next;
                }
            }
            L::KEY_XATTR_ITEM => {
                let mut pos = 0usize;
                while pos + L::DIR_ITEM_HDR_SIZE <= data.len() {
                    let data_len = L::le16(data, pos + L::DIR_ITEM_DATA_LEN).unwrap_or(0) as usize;
                    let name_len = L::le16(data, pos + L::DIR_ITEM_NAME_LEN).unwrap_or(0) as usize;
                    let name_start = pos + L::DIR_ITEM_HDR_SIZE;
                    let Some(name_end) = name_start.checked_add(name_len) else {
                        break;
                    };
                    let Some(val_end) = name_end.checked_add(data_len) else {
                        break;
                    };
                    if val_end > data.len() {
                        break;
                    }
                    let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
                    let value = data[name_end..val_end].to_vec();
                    self.xattrs
                        .entry(key.objectid)
                        .or_default()
                        .push(XattrEntry { name, value });
                    pos = val_end;
                }
            }
            L::KEY_EXTENT_DATA => {
                if let Some(ext) = FileExtent::parse(key.offset, data) {
                    self.extents.entry(key.objectid).or_default().push(ext);
                }
            }
            _ => {}
        }
    }

    fn finalize_extents(&mut self) {
        for exts in self.extents.values_mut() {
            exts.sort_by_key(|e| e.logical_offset);
        }
    }

    /// Reconstruct normalized paths from `root_dirid` using breadth-first traversal.
    fn build_paths(&self, root_dirid: u64) -> BTreeMap<u64, String> {
        let mut children: BTreeMap<u64, Vec<&DirEntry>> = BTreeMap::new();
        for d in &self.dirents {
            if d.target_key.key_type == L::KEY_ROOT_ITEM {
                continue;
            }
            children.entry(d.parent_ino).or_default().push(d);
        }
        let mut paths = BTreeMap::new();
        paths.insert(root_dirid, "/".to_owned());
        let mut queue = VecDeque::new();
        queue.push_back((root_dirid, "/".to_owned(), 0usize));
        let mut visited_dirs = BTreeSet::new();
        visited_dirs.insert(root_dirid);
        while let Some((dir_ino, dir_path, depth)) = queue.pop_front() {
            if depth >= L::MAX_DIR_DEPTH {
                continue;
            }
            let Some(entries) = children.get(&dir_ino) else {
                continue;
            };
            for d in entries {
                let target = d.target_key.objectid;
                let part = sanitize_component(&d.name);
                let full = if dir_path == "/" {
                    format!("/{part}")
                } else {
                    format!("{dir_path}/{part}")
                };
                paths.entry(target).or_insert_with(|| full.clone());
                if d.file_type == L::FT_DIR && visited_dirs.insert(target) {
                    queue.push_back((target, full, depth + 1));
                }
            }
        }
        paths
    }

    fn path_for(&self, ino: u64, paths: &BTreeMap<u64, String>) -> String {
        if let Some(p) = paths.get(&ino) {
            return p.clone();
        }
        if let Some(d) = self
            .dirents
            .iter()
            .find(|d| d.target_key.objectid == ino && d.target_key.key_type != L::KEY_ROOT_ITEM)
        {
            return format!("/{}", sanitize_component(&d.name));
        }
        format!("/inode_{ino}")
    }
}

/// One live entry reported by `inspect --live-tree`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveEntry {
    pub subvolume: String,
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub crtime: i64,
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub xattrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Internal plan for reconstructing one file candidate.
#[derive(Clone, Debug)]
struct FilePlan {
    subvol_id: u64,
    subvol_name: String,
    path: String,
    name: String,
    inode: InodeItem,
    extents: Vec<FileExtent>,
    xattr_names: Vec<String>,
    source_gen: u64,
    engine: Engine,
    confidence: &'static str,
    is_prev_version: bool,
    runs: Vec<Run>,
    flags: Vec<String>,
    details: Vec<String>,
}

/// Opened read-only Btrfs volume state.
pub(crate) struct Volume {
    pub sb: Superblock,
    pub sb_copies: Vec<Superblock>,
    pub chunks: ChunkMap,
    pub subvolumes: Vec<SubvolumeInfo>,
    pub warnings: Vec<String>,
    pub orphan_scan_limited: bool,
    pub backup_root_rollback_gen: Option<u64>,
    plans: Vec<FilePlan>,
}

impl Volume {
    /// Open a Btrfs volume read-only, loading superblocks, Chunk Tree, Root Tree, all
    /// subvolumes/snapshots, and running a bounded orphan CoW leaf scan.
    pub(crate) fn open(media: &mut impl Media, progress: &Progress) -> Result<Self> {
        Self::open_with_options(media, progress, true)
    }

    /// Open a Btrfs volume read-only, optionally skipping orphan CoW leaf scanning
    /// (used by targeted `--only` scans).
    pub(crate) fn open_with_options(
        media: &mut impl Media,
        progress: &Progress,
        scan_orphans: bool,
    ) -> Result<Self> {
        let (mut sb, sb_copies, mut warnings) = load_best(media)?;
        let (mut chunks, sys_warnings) = ChunkMap::from_sys_chunk_array(&sb.sys_chunk_array);
        warnings.extend(sys_warnings);

        let mut live_logical_nodes = BTreeSet::new();
        let mut live_physical_nodes = BTreeSet::new();
        let chunk_warnings = chunks.load_chunk_tree(media, &sb, &mut live_logical_nodes);
        let media_len = media.len();
        for &logical in &live_logical_nodes {
            for phys in chunks.physical_copies(logical, sb.dev_id, media_len) {
                live_physical_nodes.insert(phys);
            }
        }

        // Parse Root Tree for subvolumes, snapshots, and ROOT_REF names.
        let (mut raw_roots, mut root_refs, root_issues, root_fatal) = load_root_tree(
            media,
            &chunks,
            &sb,
            sb.root,
            &mut live_logical_nodes,
            &mut live_physical_nodes,
        );

        let mut primary_fs_unreadable = false;
        if !root_fatal && !raw_roots.is_empty() {
            let probe_target = raw_roots
                .get(&L::FS_TREE_OBJECTID)
                .map(|(_, ri)| ri.bytenr)
                .or_else(|| raw_roots.values().next().map(|(_, ri)| ri.bytenr));
            if let Some(bytenr) = probe_target {
                let (inodes, fatal) = probe_fs_tree_readable(media, &chunks, &sb, bytenr);
                primary_fs_unreadable = fatal && inodes == 0;
            }
        }

        let mut backup_root_rollback_gen: Option<u64> = None;
        if (root_fatal || raw_roots.is_empty() || primary_fs_unreadable)
            && !sb.backup_roots.is_empty()
        {
            let mut candidates = sb.backup_roots.clone();
            candidates.sort_by(|a, b| {
                b.tree_root_gen
                    .cmp(&a.tree_root_gen)
                    .then_with(|| b.chunk_root_gen.cmp(&a.chunk_root_gen))
            });
            for br in candidates {
                if br.tree_root == sb.root
                    && (br.chunk_root == 0 || br.chunk_root == sb.chunk_root)
                    && (br.fs_root == 0 || !primary_fs_unreadable)
                {
                    continue;
                }
                let mut cand_sb = sb.clone();
                cand_sb.root = br.tree_root;
                cand_sb.root_level = br.tree_root_level;
                cand_sb.generation = br.tree_root_gen;
                let mut cand_logical = BTreeSet::new();
                let mut cand_physical = BTreeSet::new();
                let cand_chunks = if br.chunk_root != 0 && br.chunk_root != sb.chunk_root {
                    cand_sb.chunk_root = br.chunk_root;
                    cand_sb.chunk_root_level = br.chunk_root_level;
                    let (mut cm, _) = ChunkMap::from_sys_chunk_array(&cand_sb.sys_chunk_array);
                    let cw = cm.load_chunk_tree(media, &cand_sb, &mut cand_logical);
                    if cw.is_empty() && !cm.all_chunks().is_empty() {
                        cm
                    } else {
                        cand_logical = live_logical_nodes.clone();
                        cand_physical = live_physical_nodes.clone();
                        chunks.clone()
                    }
                } else {
                    cand_logical = live_logical_nodes.clone();
                    cand_physical = live_physical_nodes.clone();
                    chunks.clone()
                };
                for &logical in &cand_logical {
                    for phys in cand_chunks.physical_copies(logical, cand_sb.dev_id, media_len) {
                        cand_physical.insert(phys);
                    }
                }
                let (mut cand_roots, cand_refs, _cand_issues, cand_fatal) = load_root_tree(
                    media,
                    &cand_chunks,
                    &cand_sb,
                    cand_sb.root,
                    &mut cand_logical,
                    &mut cand_physical,
                );
                if cand_fatal || cand_roots.is_empty() {
                    continue;
                }
                // Check that the FS tree is readable (falling back to `br.fs_root` if recorded).
                let mut fs_ok = false;
                if let Some((_off, ri)) = cand_roots.get_mut(&L::FS_TREE_OBJECTID) {
                    let (inodes, fatal) =
                        probe_fs_tree_readable(media, &cand_chunks, &cand_sb, ri.bytenr);
                    if !fatal && inodes > 0 {
                        fs_ok = true;
                    } else if br.fs_root != 0 && br.fs_root != ri.bytenr {
                        let (fb_inodes, fb_fatal) =
                            probe_fs_tree_readable(media, &cand_chunks, &cand_sb, br.fs_root);
                        if !fb_fatal && fb_inodes > 0 {
                            ri.bytenr = br.fs_root;
                            ri.level = br.fs_root_level;
                            ri.generation = br.fs_root_gen;
                            fs_ok = true;
                        }
                    }
                } else if let Some((_, ri)) = cand_roots.values().next() {
                    let (inodes, fatal) =
                        probe_fs_tree_readable(media, &cand_chunks, &cand_sb, ri.bytenr);
                    fs_ok = !fatal && inodes > 0;
                }
                if !fs_ok {
                    continue;
                }
                let orig_root = sb.root;
                let orig_gen = sb.generation;
                warnings.push(format!(
                    "BTRFS_BACKUP_ROOT_ROLLBACK root tree at logical {orig_root} (generation {orig_gen}) is corrupted or unreadable; rolled back to backup root at logical {} (generation {}).",
                    br.tree_root, br.tree_root_gen
                ));
                sb = cand_sb;
                chunks = cand_chunks;
                live_logical_nodes = cand_logical;
                live_physical_nodes = cand_physical;
                raw_roots = cand_roots;
                root_refs = cand_refs;
                backup_root_rollback_gen = Some(br.tree_root_gen);
                break;
            }
        }
        if backup_root_rollback_gen.is_none() {
            warnings.extend(chunk_warnings);
            for issue in root_issues {
                push_walk_issue(&mut warnings, "root tree", issue);
            }
        }

        let mut phase = progress.phase(
            "btrfs_trees",
            "Reading Btrfs subvolumes and snapshots",
            raw_roots.len().max(1) as u64,
        )?;

        let mut subvolumes: Vec<SubvolumeInfo> = Vec::new();
        let mut trees: BTreeMap<u64, (FsTree, BTreeMap<u64, String>)> = BTreeMap::new();
        let mut active_uuid_to_id: BTreeMap<[u8; 16], u64> = BTreeMap::new();

        for (&id, &(_off, ref ri)) in &raw_roots {
            let (parent_id, name) = if id == L::FS_TREE_OBJECTID {
                (None, "default".to_owned())
            } else if let Some((pid, rname)) = root_refs.get(&id) {
                (Some(*pid), rname.clone())
            } else {
                (None, format!("subvol_{id}"))
            };
            let is_snapshot = ri.parent_uuid.iter().any(|&b| b != 0);
            let is_readonly = ri.flags & L::ROOT_SUBVOL_RDONLY != 0;
            if !is_snapshot && ri.uuid.iter().any(|&b| b != 0) {
                active_uuid_to_id.insert(ri.uuid, id);
            }

            let mut fs_tree = FsTree::default();
            btree::walk_tree(
                media,
                &chunks,
                &sb,
                ri.bytenr,
                &mut live_logical_nodes,
                &mut live_physical_nodes,
                |_hdr, items| {
                    for item in items {
                        fs_tree.ingest_item(item.key, &item.data);
                    }
                },
                |issue| push_walk_issue(&mut warnings, &format!("subvolume {name} ({id})"), issue),
            );
            fs_tree.finalize_extents();
            let paths = fs_tree.build_paths(ri.root_dirid);
            let live_files = fs_tree
                .inodes
                .values()
                .filter(|i| i.is_file() && i.ino != ri.root_dirid)
                .count();
            let live_dirs = fs_tree
                .inodes
                .values()
                .filter(|i| i.is_dir() && i.ino != ri.root_dirid)
                .count();
            subvolumes.push(SubvolumeInfo {
                id,
                name,
                parent_id,
                root_dirid: ri.root_dirid,
                bytenr: ri.bytenr,
                level: ri.level,
                generation: ri.generation,
                flags: ri.flags,
                uuid: L::format_uuid(&ri.uuid),
                parent_uuid: is_snapshot.then(|| L::format_uuid(&ri.parent_uuid)),
                is_snapshot,
                is_readonly,
                live_files,
                live_dirs,
            });
            trees.insert(id, (fs_tree, paths));
            phase.advance()?;
        }

        // Track shared non-zero `disk_bytenr` across distinct `(subvol_id, ino)` pairs for CLONED_EXTENT.
        let mut extent_owners: HashMap<u64, BTreeSet<(u64, u64)>> = HashMap::new();
        for sv in &subvolumes {
            if let Some((tree, _)) = trees.get(&sv.id) {
                for (&ino, exts) in &tree.extents {
                    for ext in exts {
                        if ext.extent_type == L::EXTENT_TYPE_REG && ext.disk_bytenr != 0 {
                            extent_owners
                                .entry(ext.disk_bytenr)
                                .or_default()
                                .insert((sv.id, ino));
                        }
                    }
                }
            }
        }

        let active_count = subvolumes.iter().filter(|s| !s.is_snapshot).count();
        let mut plans = Vec::new();
        let mut recovered_snap_inos: BTreeSet<u64> = BTreeSet::new();
        let mut active_ino_set: BTreeSet<u64> = BTreeSet::new();

        // 1. Live files from active (non-snapshot) subvolumes.
        for sv in subvolumes.iter().filter(|s| !s.is_snapshot) {
            let Some((tree, paths)) = trees.get(&sv.id) else {
                continue;
            };
            for inode in tree.inodes.values() {
                if !inode.is_file() || inode.ino == sv.root_dirid {
                    continue;
                }
                active_ino_set.insert(inode.ino);
                let rel_path = tree.path_for(inode.ino, paths);
                let full_path = if active_count > 1 {
                    format!("/{}{}", sanitize_component(&sv.name), rel_path)
                } else {
                    rel_path
                };
                plans.push(build_plan(
                    sv.id,
                    &sv.name,
                    full_path,
                    inode,
                    tree,
                    &chunks,
                    &sb,
                    media_len,
                    &extent_owners,
                    inode.transid,
                    Engine::Live,
                    "LIVE",
                    false,
                    vec![format!(
                        "Btrfs live file in subvolume '{}' (id {}, inode {})",
                        sv.name, sv.id, inode.ino
                    )],
                ));
            }
        }

        // 2. Snapshot files deleted or changed relative to their active parent subvolume.
        for sv in subvolumes.iter().filter(|s| s.is_snapshot) {
            let Some((tree, paths)) = trees.get(&sv.id) else {
                continue;
            };
            let parent_subvol_id = raw_roots
                .get(&sv.id)
                .and_then(|(_, ri)| active_uuid_to_id.get(&ri.parent_uuid).copied())
                .or_else(|| sv.parent_id.filter(|pid| trees.contains_key(pid)))
                .or_else(|| {
                    subvolumes
                        .iter()
                        .find(|cand| !cand.is_snapshot)
                        .map(|cand| cand.id)
                });
            let parent_tree = parent_subvol_id.and_then(|pid| trees.get(&pid).map(|(t, p)| (t, p)));

            for inode in tree.inodes.values() {
                if !inode.is_file() || inode.ino == sv.root_dirid {
                    continue;
                }
                let rel_path = tree.path_for(inode.ino, paths);
                let (is_prev, skip) = match parent_tree {
                    Some((pt, ppaths)) => {
                        if let Some(live_ino) = pt.inodes.get(&inode.ino) {
                            let same = live_ino.size == inode.size
                                && live_ino.mtime == inode.mtime
                                && live_ino.transid == inode.transid;
                            (!same, same)
                        } else if let Some((_lid, live_ino)) = pt
                            .inodes
                            .iter()
                            .find(|(lid, li)| li.is_file() && ppaths.get(lid) == Some(&rel_path))
                        {
                            let same = live_ino.size == inode.size && live_ino.mtime == inode.mtime;
                            (!same, same)
                        } else {
                            (false, false)
                        }
                    }
                    None => (false, false),
                };
                if skip {
                    continue;
                }
                recovered_snap_inos.insert(inode.ino);
                let mode_tag = if sv.is_readonly {
                    "read-only"
                } else {
                    "writable"
                };
                let mut plan = build_plan(
                    sv.id,
                    &sv.name,
                    rel_path,
                    inode,
                    tree,
                    &chunks,
                    &sb,
                    media_len,
                    &extent_owners,
                    sv.generation,
                    Engine::Snapshot,
                    "SNAPSHOT",
                    is_prev,
                    vec![format!(
                        "Btrfs {mode_tag} snapshot '{}' (id {}, gen {})",
                        sv.name, sv.id, sv.generation
                    )],
                );
                plan.flags.push("SNAPSHOT_VERIFIED".into());
                plans.push(plan);
            }
        }

        // 3. Bounded orphan CoW leaf recovery (`Engine::Orphan`).
        let mut orphan_scan_limited = false;
        if scan_orphans {
            let mut ophase =
                progress.phase("btrfs_orphans", "Scanning orphan Btrfs leaf nodes", 1)?;
            let step = u64::from(sb.nodesize);
            let mut scanned = 0usize;
            let mut orphan_tree = FsTree::default();
            let mut orphan_owner: BTreeMap<u64, u64> = BTreeMap::new();
            let mut orphan_gen: BTreeMap<u64, u64> = BTreeMap::new();

            'chunks: for chunk in chunks.all_chunks() {
                let mut off = 0u64;
                while off.saturating_add(step) <= chunk.length {
                    if scanned >= L::MAX_ORPHAN_SCAN_NODES {
                        orphan_scan_limited = true;
                        break 'chunks;
                    }
                    let logical = chunk.logical.saturating_add(off);
                    off += step;
                    if live_logical_nodes.contains(&logical) {
                        continue;
                    }
                    let MapResult::Mapped {
                        physical, max_len, ..
                    } = chunks.map_logical(logical, sb.dev_id, media_len)
                    else {
                        continue;
                    };
                    if max_len < step || live_physical_nodes.contains(&physical) {
                        continue;
                    }
                    scanned += 1;
                    let Ok(raw) = super::read_vec(media, physical, step, L::MAX_NODESIZE as u64)
                    else {
                        continue;
                    };
                    let Ok(hdr) = btree::parse_header(&raw) else {
                        continue;
                    };
                    if hdr.level != 0
                        || hdr.nritems == 0
                        || hdr.fsid != sb.fsid
                        || (sb.generation > 0 && hdr.generation > sb.generation)
                    {
                        continue;
                    }
                    if sb.verify_node_csum(&raw) == CsumResult::Mismatch {
                        continue;
                    }
                    let Ok(items) = btree::parse_leaf_items(&raw, &hdr) else {
                        continue;
                    };
                    let has_fs_item = items.iter().any(|it| {
                        matches!(
                            it.key.key_type,
                            L::KEY_INODE_ITEM
                                | L::KEY_DIR_ITEM
                                | L::KEY_DIR_INDEX
                                | L::KEY_EXTENT_DATA
                        )
                    });
                    if !has_fs_item {
                        continue;
                    }
                    for item in items {
                        if item.key.key_type == L::KEY_INODE_ITEM {
                            let ino = item.key.objectid;
                            let prev = orphan_gen.get(&ino).copied().unwrap_or(0);
                            if hdr.generation >= prev {
                                orphan_gen.insert(ino, hdr.generation);
                                orphan_owner.insert(ino, hdr.owner);
                                orphan_tree.ingest_item(item.key, &item.data);
                            }
                        } else {
                            orphan_tree.ingest_item(item.key, &item.data);
                        }
                    }
                }
            }
            orphan_tree.finalize_extents();
            let orphan_paths =
                orphan_tree.build_paths(sb.root_dir_objectid.max(L::FIRST_FREE_OBJECTID));
            for inode in orphan_tree.inodes.values() {
                if !inode.is_file() || inode.ino == L::FIRST_FREE_OBJECTID {
                    continue;
                }
                if active_ino_set.contains(&inode.ino) || recovered_snap_inos.contains(&inode.ino) {
                    continue;
                }
                let owner = orphan_owner.get(&inode.ino).copied().unwrap_or(0);
                let leaf_gen = orphan_gen.get(&inode.ino).copied().unwrap_or(inode.transid);
                let rel_path = orphan_tree.path_for(inode.ino, &orphan_paths);
                let mut plan = build_plan(
                    owner,
                    "orphan",
                    rel_path,
                    inode,
                    &orphan_tree,
                    &chunks,
                    &sb,
                    media_len,
                    &extent_owners,
                    leaf_gen,
                    Engine::Orphan,
                    "MAPPED_ORPHAN",
                    false,
                    vec![format!(
                        "Btrfs unreferenced CoW leaf node (owner {owner}, gen {leaf_gen}, inode {})",
                        inode.ino
                    )],
                );
                plan.flags.push("LOW_CONFIDENCE".into());
                plans.push(plan);
            }
            ophase.set(1)?;
        }

        if orphan_scan_limited {
            warnings.push(
                "BTRFS_ORPHAN_SCAN_LIMIT orphan CoW leaf scan reached safety cap; older unreferenced nodes beyond the cap were not scanned."
                    .into(),
            );
        }

        Ok(Self {
            sb,
            sb_copies,
            chunks,
            subvolumes,
            warnings,
            orphan_scan_limited,
            backup_root_rollback_gen,
            plans,
        })
    }

    /// Build candidate rows matching `only` (all rows when `only` is empty).
    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let selected: Vec<&FilePlan> = self
            .plans
            .iter()
            .filter(|p| crate::match_path::only_matches(only, &p.path, false))
            .collect();
        let mut phase = progress.phase(
            "btrfs_candidates",
            "Checking Btrfs candidates",
            selected.len() as u64,
        )?;
        progress.found(selected.len());
        let mut rows = Vec::with_capacity(selected.len());
        for p in selected {
            let is_live = p.engine == Engine::Live;
            let event = Event {
                attributes: Some(p.inode.attributes()),
                ino: u32::try_from(p.inode.ino).ok(),
                generation: u32::try_from(p.inode.generation & 0xFFFF_FFFF).ok(),
                size: p.inode.size,
                atime: Some(p.inode.atime.0),
                mtime: Some(p.inode.mtime.0),
                ctime: Some(p.inode.ctime.0),
                crtime: Some(p.inode.otime.0),
                uid: Some(p.inode.uid),
                deleted_at: None,
                deleted_seq: (!is_live)
                    .then(|| u32::try_from(p.source_gen & 0xFFFF_FFFF).ok())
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
                trusted: matches!(p.engine, Engine::Live | Engine::Snapshot),
                evidence: Evidence {
                    engine: p.engine,
                    name_status: if matches!(p.engine, Engine::Live | Engine::Snapshot) {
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
            let cand = self.stream_plan(media, p, event, &mut progress.watch(std::io::sink()))?;
            let _ = (p.subvol_id, &p.subvol_name, &p.xattr_names);
            rows.push(cand);
            phase.advance()?;
        }
        Ok(rows)
    }

    /// Stream one candidate matching a catalog `Event`.
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let Some(plan) = self.plans.iter().find(|p| {
            p.path == event.path
                && p.inode.size == event.size
                && p.engine == event.evidence.engine
                && (event.ino.is_none() || u32::try_from(p.inode.ino).ok() == event.ino)
        }) else {
            return Err(invalid(format!(
                "Btrfs candidate {} is no longer present in the volume metadata",
                event.path
            )));
        };
        self.stream_plan(media, plan, event, out)
    }

    fn stream_plan(
        &self,
        media: &mut impl Media,
        plan: &FilePlan,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let max_size = media.len().saturating_mul(2).max(16 << 20);
        let file_size = plan.inode.size.min(max_size);
        let mut hash = forensics::hashes::MultiHasher::new();
        let mut damage: Vec<[u64; 2]> = Vec::new();
        let mut nonzero = false;
        let mut cursor = 0u64;
        let mut mapped_bytes = 0u64;

        let push_damage = |damage: &mut Vec<[u64; 2]>, start: u64, end: u64| {
            if start >= end {
                return;
            }
            match damage.last_mut() {
                Some(last) if last[1] == start => last[1] = end,
                _ => damage.push([start, end]),
            }
        };
        if plan.inode.size > max_size {
            push_damage(&mut damage, file_size, plan.inode.size);
            event.evidence.flags.push("IMPLAUSIBLE_FILE_SIZE".into());
            event.evidence.details.push(format!(
                "Claimed file size ({} bytes) exceeds plausible sparse bound ({max_size} bytes)",
                plan.inode.size
            ));
        }

        let mut emit = |buf: &[u8], is_nonzero: &mut bool| -> Result<()> {
            if buf.is_empty() {
                return Ok(());
            }
            *is_nonzero |= buf.iter().any(|&b| b != 0);
            hash.update(buf);
            out.write_all(buf)?;
            Ok(())
        };

        for ext in &plan.extents {
            if cursor >= file_size {
                break;
            }
            let ext_end = ext
                .logical_offset
                .saturating_add(ext.num_bytes)
                .min(file_size);
            if ext.logical_offset > cursor {
                let gap = (ext.logical_offset.min(file_size) - cursor) as usize;
                let zeros = vec![0u8; gap.min(1 << 20)];
                let mut left = gap;
                while left > 0 {
                    let take = left.min(zeros.len());
                    emit(&zeros[..take], &mut nonzero)?;
                    left -= take;
                }
                cursor = ext.logical_offset.min(file_size);
            }
            if ext_end <= cursor {
                continue;
            }
            let skip = (cursor - ext.logical_offset) as usize;
            let want = (ext_end - cursor) as usize;

            if ext.encryption != 0 {
                push_damage(&mut damage, cursor, ext_end);
                event.evidence.flags.push("ENCRYPT".into());
                let zeros = vec![0u8; want];
                emit(&zeros, &mut nonzero)?;
                cursor = ext_end;
                continue;
            }

            if ext.extent_type == L::EXTENT_TYPE_INLINE {
                let Some(ref raw_inline) = ext.inline_data else {
                    push_damage(&mut damage, cursor, ext_end);
                    let zeros = vec![0u8; want];
                    emit(&zeros, &mut nonzero)?;
                    cursor = ext_end;
                    continue;
                };
                let max_ram = usize::try_from(ext.ram_bytes)
                    .unwrap_or(want)
                    .max(want)
                    .min(L::MAX_DECOMPRESSED_BYTES);
                match btree::decompress_extent(
                    ext.compression,
                    raw_inline,
                    max_ram,
                    self.sb.sectorsize,
                ) {
                    Ok(decoded) => {
                        let start = skip.min(decoded.len());
                        let avail = decoded.len().saturating_sub(start).min(want);
                        emit(&decoded[start..start + avail], &mut nonzero)?;
                        if avail < want {
                            push_damage(&mut damage, cursor + avail as u64, ext_end);
                            let zeros = vec![0u8; want - avail];
                            emit(&zeros, &mut nonzero)?;
                        } else {
                            mapped_bytes += avail as u64;
                        }
                    }
                    Err(e) => {
                        push_damage(&mut damage, cursor, ext_end);
                        forensics::push_flag(&mut event.evidence.flags, "BTRFS_DECODE_FAILED");
                        event
                            .evidence
                            .details
                            .push(format!("inline decode failed: {e}"));
                        let zeros = vec![0u8; want];
                        emit(&zeros, &mut nonzero)?;
                    }
                }
                cursor = ext_end;
                continue;
            }

            // Sparse hole or prealloc extent.
            if ext.extent_type == L::EXTENT_TYPE_PREALLOC || ext.disk_bytenr == 0 {
                let zeros = vec![0u8; want.min(1 << 20)];
                let mut left = want;
                while left > 0 {
                    let take = left.min(zeros.len());
                    emit(&zeros[..take], &mut nonzero)?;
                    left -= take;
                }
                cursor = ext_end;
                continue;
            }

            // Regular extent (uncompressed or zlib/LZO/zstd compressed).
            if ext.compression == L::COMPRESS_NONE {
                let read_logical = ext
                    .disk_bytenr
                    .saturating_add(ext.extent_offset)
                    .saturating_add(skip as u64);
                let disk_cap = ext
                    .disk_num_bytes
                    .saturating_sub(ext.extent_offset.saturating_add(skip as u64));
                let take_u64 = (want as u64).min(disk_cap);
                let take = usize::try_from(take_u64).unwrap_or(0);
                match self
                    .chunks
                    .read_logical(media, read_logical, take, self.sb.dev_id)
                {
                    Ok(data) => {
                        emit(&data, &mut nonzero)?;
                        mapped_bytes += data.len() as u64;
                        if data.len() < want {
                            push_damage(&mut damage, cursor + data.len() as u64, ext_end);
                            let zeros = vec![0u8; want - data.len()];
                            emit(&zeros, &mut nonzero)?;
                        }
                    }
                    Err(e) => {
                        push_damage(&mut damage, cursor, ext_end);
                        event
                            .evidence
                            .details
                            .push(format!("extent read failed: {e}"));
                        let zeros = vec![0u8; want];
                        emit(&zeros, &mut nonzero)?;
                    }
                }
            } else {
                let comp_len = match usize::try_from(ext.disk_num_bytes) {
                    Ok(n) if n > 0 && n <= L::MAX_DECOMPRESSED_BYTES => n,
                    _ => {
                        push_damage(&mut damage, cursor, ext_end);
                        forensics::push_flag(&mut event.evidence.flags, "BTRFS_DECODE_FAILED");
                        let zeros = vec![0u8; want];
                        emit(&zeros, &mut nonzero)?;
                        cursor = ext_end;
                        continue;
                    }
                };
                match self
                    .chunks
                    .read_logical(media, ext.disk_bytenr, comp_len, self.sb.dev_id)
                {
                    Ok(comp_bytes) => {
                        let max_ram = usize::try_from(ext.ram_bytes)
                            .unwrap_or(L::MAX_DECOMPRESSED_BYTES)
                            .min(L::MAX_DECOMPRESSED_BYTES);
                        match btree::decompress_extent(
                            ext.compression,
                            &comp_bytes,
                            max_ram,
                            self.sb.sectorsize,
                        ) {
                            Ok(decoded) => {
                                let slice_start = usize::try_from(ext.extent_offset)
                                    .unwrap_or(usize::MAX)
                                    .saturating_add(skip)
                                    .min(decoded.len());
                                let avail = decoded.len().saturating_sub(slice_start).min(want);
                                emit(&decoded[slice_start..slice_start + avail], &mut nonzero)?;
                                if avail < want {
                                    push_damage(&mut damage, cursor + avail as u64, ext_end);
                                    let zeros = vec![0u8; want - avail];
                                    emit(&zeros, &mut nonzero)?;
                                } else {
                                    mapped_bytes += avail as u64;
                                }
                            }
                            Err(e) => {
                                push_damage(&mut damage, cursor, ext_end);
                                forensics::push_flag(
                                    &mut event.evidence.flags,
                                    "BTRFS_DECODE_FAILED",
                                );
                                event
                                    .evidence
                                    .details
                                    .push(format!("compressed extent decode failed: {e}"));
                                let zeros = vec![0u8; want];
                                emit(&zeros, &mut nonzero)?;
                            }
                        }
                    }
                    Err(e) => {
                        push_damage(&mut damage, cursor, ext_end);
                        event
                            .evidence
                            .details
                            .push(format!("compressed extent read failed: {e}"));
                        let zeros = vec![0u8; want];
                        emit(&zeros, &mut nonzero)?;
                    }
                }
            }
            cursor = ext_end;
        }

        if cursor < file_size {
            let tail = (file_size - cursor) as usize;
            let zeros = vec![0u8; tail.min(1 << 20)];
            let mut left = tail;
            while left > 0 {
                let take = left.min(zeros.len());
                emit(&zeros[..take], &mut nonzero)?;
                left -= take;
            }
        }

        let is_live = event.is_live();
        event.status = if is_live {
            if !damage.is_empty() || media.impaired() {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if !damage.is_empty() {
            "PARTIAL"
        } else if media.impaired() {
            "UNVERIFIED"
        } else if !nonzero && file_size > 0 {
            "TRIMMED_SUSPECT"
        } else if event.evidence.engine == Engine::Snapshot {
            "VERIFIED"
        } else {
            // Orphan CoW leaf candidates never earn VERIFIED.
            "UNVERIFIED"
        }
        .into();

        let digests = hash.finalize();
        let mut candidate = Candidate {
            event,
            free_block_ratio: if is_live || file_size == 0 {
                0.0
            } else {
                mapped_bytes as f64 / file_size as f64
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

    /// Return all live files across active subvolumes for `inspect --live-tree`.
    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::new();
        for p in self.plans.iter().filter(|p| p.engine == Engine::Live) {
            let compressed = p.extents.iter().find_map(FileExtent::codec_name);
            let mut bytes = Vec::new();
            let dummy_event = Event {
                attributes: Some(p.inode.attributes()),
                ino: u32::try_from(p.inode.ino).ok(),
                generation: u32::try_from(p.inode.generation & 0xFFFF_FFFF).ok(),
                size: p.inode.size,
                atime: Some(p.inode.atime.0),
                mtime: Some(p.inode.mtime.0),
                ctime: Some(p.inode.ctime.0),
                crtime: Some(p.inode.otime.0),
                uid: Some(p.inode.uid),
                deleted_at: None,
                deleted_seq: None,
                commit_time: None,
                name: p.name.clone(),
                path: p.path.clone(),
                name_evidence: vec![p.path.clone()],
                runs: p.runs.clone(),
                kind: "LIVE".into(),
                status: "LIVE".into(),
                trusted: true,
                evidence: Evidence {
                    engine: Engine::Live,
                    name_status: NameStatus::Verified,
                    git_oid: None,
                    name_hypotheses: Vec::new(),
                    duplicate_group: None,
                    orphan_map: None,
                    confidence: "LIVE".into(),
                    flags: p.flags.clone(),
                    size_known: true,
                    size_exact: true,
                    variables: Vec::new(),
                    details: p.details.clone(),
                    reused_by: Vec::new(),
                },
            };
            let (sha256, problem) = match self.stream_plan(media, p, dummy_event, &mut bytes) {
                Ok(cand) if cand.damaged_ranges.is_empty() => {
                    let _ = Sha256::digest([]);
                    (Some(cand.content_sha256), None)
                }
                Ok(_) => (None, Some("BTRFS_EXTENT_UNREADABLE".into())),
                Err(e) => (None, Some(e.to_string())),
            };
            out.push(LiveEntry {
                subvolume: p.subvol_name.clone(),
                path: p.path.clone(),
                kind: "file",
                size: p.inode.size,
                atime: p.inode.atime.0,
                mtime: p.inode.mtime.0,
                ctime: p.inode.ctime.0,
                crtime: p.inode.otime.0,
                sha256,
                compressed,
                xattrs: p.xattr_names.clone(),
                problem,
            });
        }
        out.sort_by(|a, b| (&a.subvolume, &a.path).cmp(&(&b.subvolume, &b.path)));
        Ok(out)
    }

    /// JSON metadata report for `inspect`.
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "filesystem": "btrfs",
            "uuid": self.sb.uuid,
            "label": self.sb.label,
            "superblock_source": self.sb.source_name,
            "superblock_copies": self.sb_copies.len(),
            "csum_type": self.sb.csum_type,
            "csum_algo": self.sb.csum_algo,
            "sectorsize": self.sb.sectorsize,
            "nodesize": self.sb.nodesize,
            "generation": self.sb.generation,
            "total_bytes": self.sb.total_bytes,
            "bytes_used": self.sb.bytes_used,
            "num_devices": self.sb.num_devices,
            "chunks": self.chunks.all_chunks().len(),
            "subvolumes": self.subvolumes,
            "journal": false,
            "deleted_candidates": self.plans.iter().filter(|p| p.engine != Engine::Live).count(),
            "orphan_scan_limited": self.orphan_scan_limited,
            "backup_root_rollback_generation": self.backup_root_rollback_gen,
        })
    }
}

type RootTreeScan = (
    BTreeMap<u64, (u64, RawRootItem)>,
    BTreeMap<u64, (u64, String)>,
    Vec<WalkIssue>,
    bool,
);

fn is_fatal_walk_issue(issue: &WalkIssue) -> bool {
    matches!(
        issue,
        WalkIssue::Unreadable { .. } | WalkIssue::BadChecksum { .. } | WalkIssue::Corrupt { .. }
    )
}

fn load_root_tree(
    media: &mut impl Media,
    chunks: &ChunkMap,
    sb: &Superblock,
    root_bytenr: u64,
    live_logical: &mut BTreeSet<u64>,
    live_physical: &mut BTreeSet<u64>,
) -> RootTreeScan {
    let mut raw_roots: BTreeMap<u64, (u64, RawRootItem)> = BTreeMap::new();
    let mut root_refs: BTreeMap<u64, (u64, String)> = BTreeMap::new();
    let mut issues = Vec::new();
    let mut fatal = false;
    btree::walk_tree(
        media,
        chunks,
        sb,
        root_bytenr,
        live_logical,
        live_physical,
        |_hdr, items| {
            for item in items {
                match item.key.key_type {
                    L::KEY_ROOT_ITEM => {
                        let id = item.key.objectid;
                        if (id == L::FS_TREE_OBJECTID
                            || (L::FIRST_FREE_OBJECTID..=L::LAST_FREE_OBJECTID).contains(&id))
                            && let Some(ri) = RawRootItem::parse(&item.data)
                        {
                            let replace = raw_roots
                                .get(&id)
                                .is_none_or(|(prev_off, _)| item.key.offset >= *prev_off);
                            if replace {
                                raw_roots.insert(id, (item.key.offset, ri));
                            }
                        }
                    }
                    L::KEY_ROOT_REF => {
                        if let Some(name) = parse_root_ref_name(&item.data) {
                            root_refs.insert(item.key.offset, (item.key.objectid, name));
                        }
                    }
                    _ => {}
                }
            }
        },
        |issue| {
            if is_fatal_walk_issue(&issue) {
                fatal = true;
            }
            issues.push(issue);
        },
    );
    (raw_roots, root_refs, issues, fatal)
}

fn probe_fs_tree_readable(
    media: &mut impl Media,
    chunks: &ChunkMap,
    sb: &Superblock,
    fs_bytenr: u64,
) -> (usize, bool) {
    let mut dummy_logical = BTreeSet::new();
    let mut dummy_physical = BTreeSet::new();
    let mut inodes = 0usize;
    let mut fatal = false;
    btree::walk_tree(
        media,
        chunks,
        sb,
        fs_bytenr,
        &mut dummy_logical,
        &mut dummy_physical,
        |_hdr, items| {
            for item in items {
                if item.key.key_type == L::KEY_INODE_ITEM {
                    inodes += 1;
                }
            }
        },
        |issue| {
            if is_fatal_walk_issue(&issue) {
                fatal = true;
            }
        },
    );
    (inodes, fatal)
}

struct RawRootItem {
    generation: u64,
    root_dirid: u64,
    bytenr: u64,
    flags: u64,
    level: u8,
    uuid: [u8; 16],
    parent_uuid: [u8; 16],
}

impl RawRootItem {
    fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < L::ROOT_ITEM_V0_SIZE {
            return None;
        }
        let mut uuid = [0u8; 16];
        let mut parent_uuid = [0u8; 16];
        if data.len() >= L::ROOT_ITEM_UUID + 16 {
            uuid.copy_from_slice(&data[L::ROOT_ITEM_UUID..L::ROOT_ITEM_UUID + 16]);
        }
        if data.len() >= L::ROOT_ITEM_PARENT_UUID + 16 {
            parent_uuid
                .copy_from_slice(&data[L::ROOT_ITEM_PARENT_UUID..L::ROOT_ITEM_PARENT_UUID + 16]);
        }
        let root_dirid = L::le64(data, L::ROOT_ITEM_ROOT_DIRID)?;
        Some(Self {
            generation: L::le64(data, L::ROOT_ITEM_GENERATION)?,
            root_dirid: if root_dirid == 0 {
                L::FIRST_FREE_OBJECTID
            } else {
                root_dirid
            },
            bytenr: L::le64(data, L::ROOT_ITEM_BYTENR)?,
            flags: L::le64(data, L::ROOT_ITEM_FLAGS)?,
            level: data[L::ROOT_ITEM_LEVEL],
            uuid,
            parent_uuid,
        })
    }
}

fn parse_root_ref_name(data: &[u8]) -> Option<String> {
    if data.len() < L::ROOT_REF_HDR_SIZE {
        return None;
    }
    let name_len = L::le16(data, L::ROOT_REF_NAME_LEN)? as usize;
    let end = L::ROOT_REF_HDR_SIZE.checked_add(name_len)?;
    if end > data.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&data[L::ROOT_REF_HDR_SIZE..end]).into_owned())
}

#[allow(clippy::too_many_arguments)]
fn build_plan(
    subvol_id: u64,
    subvol_name: &str,
    path: String,
    inode: &InodeItem,
    tree: &FsTree,
    chunks: &ChunkMap,
    sb: &Superblock,
    media_len: u64,
    extent_owners: &HashMap<u64, BTreeSet<(u64, u64)>>,
    source_gen: u64,
    engine: Engine,
    confidence: &'static str,
    is_prev_version: bool,
    details: Vec<String>,
) -> FilePlan {
    let name = path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("unnamed")
        .to_owned();
    let extents = tree.extents.get(&inode.ino).cloned().unwrap_or_default();
    let xattr_names = tree
        .xattrs
        .get(&inode.ino)
        .map(|xs| xs.iter().map(|x| x.name.clone()).collect())
        .unwrap_or_default();
    let mut flags = Vec::new();
    let mut runs = Vec::new();
    let sec = u64::from(sb.sectorsize.max(1));

    for ext in &extents {
        if let Some(codec) = ext.codec_name() {
            forensics::push_flag(
                &mut flags,
                &format!("BTRFS_COMPRESS_{}", codec.to_ascii_uppercase()),
            );
        }
        if ext.extent_type == L::EXTENT_TYPE_INLINE {
            forensics::push_flag(&mut flags, "INLINE_DATA");
            continue;
        }
        if ext.extent_type == L::EXTENT_TYPE_PREALLOC || ext.disk_bytenr == 0 {
            runs.push(Run {
                logical: ext.logical_offset / sec,
                physical: 0,
                length: ext.num_bytes.div_ceil(sec).max(1),
                unwritten: true,
            });
            continue;
        }
        let shared = extent_owners
            .get(&ext.disk_bytenr)
            .is_some_and(|owners| owners.len() > 1)
            || ext.extent_offset > 0;
        if shared {
            forensics::push_flag(&mut flags, "CLONED_EXTENT");
        }
        if ext.compression == L::COMPRESS_NONE
            && let MapResult::Mapped { physical, .. } = chunks.map_logical(
                ext.disk_bytenr.saturating_add(ext.extent_offset),
                sb.dev_id,
                media_len,
            )
        {
            runs.push(Run {
                logical: ext.logical_offset / sec,
                physical: physical / sec,
                length: ext.num_bytes.div_ceil(sec).max(1),
                unwritten: false,
            });
        }
    }

    FilePlan {
        subvol_id,
        subvol_name: subvol_name.to_owned(),
        path,
        name,
        inode: inode.clone(),
        extents,
        xattr_names,
        source_gen,
        engine,
        confidence,
        is_prev_version,
        runs,
        flags,
        details,
    }
}

fn push_walk_issue(warnings: &mut Vec<String>, label: &str, issue: WalkIssue) {
    match issue {
        WalkIssue::Unreadable { logical, detail } => warnings.push(format!(
            "BTRFS_TREE_UNREADABLE {label} node at logical {logical}: {detail}"
        )),
        WalkIssue::BadChecksum { logical } => warnings.push(format!(
            "BTRFS_TREE_CHECKSUM_BAD {label} node at logical {logical} failed checksum verification."
        )),
        WalkIssue::Corrupt { logical, detail } => warnings.push(format!(
            "BTRFS_TREE_CORRUPT {label} node at logical {logical}: {detail}"
        )),
        WalkIssue::BadGeneration {
            logical,
            node_gen,
            sb_gen,
        } => warnings.push(format!(
            "BTRFS_TREE_CORRUPT {label} node at logical {logical} has generation {node_gen} newer than superblock generation {sb_gen}."
        )),
    }
}
