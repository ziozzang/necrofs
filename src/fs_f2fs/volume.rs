//! High-level read-only F2FS volume reader: live tree, dual-checkpoint recovery, and SSA orphans.

use super::{
    checkpoint::{self, DualCheckpoints},
    layout::*,
    nat_sit::{SnapshotTables, SsaCache},
    node::{self, F2fsInode},
    superblock::Superblock,
};
use crate::{
    error::Result,
    forensics,
    fs_ext::{
        NameStatus,
        attributes::{Attributes, Stamp},
        history::{Engine, Event, Evidence},
        mapping::Run,
        recovery::Candidate,
    },
    progress::Progress,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Write,
};

/// One mapped data block address together with its parent node ownership for SSA verification.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockRef {
    pub logical_blk: u64,
    pub blkaddr: u32,
    pub owner_nid: u32,
    pub ofs_in_node: u16,
}

/// One node block traversed while resolving a file or directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeRef {
    pub nid: u32,
    pub blkaddr: u32,
}

/// One live entry displayed by `inspect --live-tree`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveEntry {
    pub path: String,
    pub kind: &'static str,
    pub ino: u32,
    pub size: u64,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub crtime: Option<i64>,
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Resolved data layout for one file candidate (live, previous checkpoint, or orphan inode).
#[derive(Clone, Debug)]
pub(crate) struct FilePlan {
    pub engine: Engine,
    pub kind: &'static str,
    pub confidence: &'static str,
    pub ino: u32,
    pub generation: u32,
    pub inode_blkaddr: u32,
    pub path: String,
    pub name: String,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub crtime: Option<i64>,
    pub inline_data: Option<Vec<u8>>,
    pub inline_data_exist: bool,
    pub block_refs: Vec<BlockRef>,
    pub node_refs: Vec<NodeRef>,
    pub compressed_algo: Option<u8>,
    pub cluster_blocks: Option<usize>,
    pub compress_csum: bool,
    pub encrypted: bool,
    pub map_incomplete: bool,
    pub ssa_corroborated: bool,
    pub reused_by_live: bool,
    pub details: Vec<String>,
    pub flags: Vec<String>,
    pub cp_ver: u64,
}

impl FilePlan {
    fn to_runs(&self) -> Vec<Run> {
        let mut runs: Vec<Run> = Vec::new();
        for br in &self.block_refs {
            if br.blkaddr == NULL_ADDR || br.blkaddr == NEW_ADDR || br.blkaddr == COMPRESS_ADDR {
                continue;
            }
            if let Some(last) = runs.last_mut()
                && !last.unwritten
                && last.logical.saturating_add(last.length) == br.logical_blk
                && last.physical.saturating_add(last.length) == u64::from(br.blkaddr)
            {
                last.length = last.length.saturating_add(1);
                continue;
            }
            runs.push(Run {
                logical: br.logical_blk,
                physical: u64::from(br.blkaddr),
                length: 1,
                unwritten: false,
            });
        }
        runs
    }

    fn make_event(&self) -> Event {
        let is_live = self.engine == Engine::Live;
        let name_status = if matches!(self.engine, Engine::Live | Engine::Checkpoint) {
            NameStatus::Verified
        } else {
            NameStatus::Estimated
        };
        let to_stamp = |sec: Option<i64>| Stamp {
            seconds_low: sec.unwrap_or(0) as u32,
            extra: 0,
        };
        Event {
            attributes: Some(Attributes {
                mode: self.mode,
                uid: self.uid,
                gid: self.gid,
                atime: to_stamp(self.atime),
                mtime: to_stamp(self.mtime),
                ctime: to_stamp(self.ctime),
                crtime: self.crtime.map(|c| to_stamp(Some(c))),
            }),
            ino: Some(self.ino),
            generation: Some(self.generation),
            size: self.size,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            crtime: self.crtime,
            uid: Some(self.uid),
            deleted_at: (!is_live)
                .then(|| u32::try_from(self.ctime.unwrap_or(0).max(0)).ok())
                .flatten(),
            deleted_seq: (!is_live).then(|| u32::try_from(self.cp_ver).unwrap_or(u32::MAX)),
            commit_time: Some(self.cp_ver),
            name: self.name.clone(),
            path: self.path.clone(),
            name_evidence: if matches!(self.engine, Engine::Live | Engine::Checkpoint) {
                vec![self.path.clone()]
            } else {
                vec![format!("f2fs_inode.i_name:{}", self.name)]
            },
            runs: self.to_runs(),
            kind: self.kind.to_owned(),
            status: if is_live { "LIVE" } else { "UNVERIFIED" }.to_owned(),
            trusted: !self.encrypted
                && !self.reused_by_live
                && !self.map_incomplete
                && (matches!(self.engine, Engine::Live | Engine::Checkpoint)
                    || self.ssa_corroborated),
            evidence: Evidence {
                engine: self.engine,
                name_status,
                git_oid: None,
                name_hypotheses: Vec::new(),
                duplicate_group: None,
                orphan_map: None,
                confidence: self.confidence.to_owned(),
                flags: self.flags.clone(),
                size_known: true,
                size_exact: true,
                variables: Vec::new(),
                details: self.details.clone(),
                reused_by: Vec::new(),
            },
        }
    }
}

/// Collected live directory tree entry (files, directories, and symlinks).
#[derive(Clone, Debug)]
pub(crate) struct TreeItem {
    pub path: String,
    pub kind: &'static str,
    pub ino: u32,
    pub size: u64,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub crtime: Option<i64>,
    pub inline: bool,
    pub compressed: bool,
    pub encrypted: bool,
    pub plan_idx: Option<usize>,
}

/// Opened read-only F2FS volume with live view, optional prior checkpoint, and SSA orphans.
pub(crate) struct Volume {
    pub sb: Superblock,
    pub cps: DualCheckpoints,
    pub encrypt_seen: bool,
    pub orphan_scan_limited: bool,
    pub warnings: Vec<String>,
    pub live_items: Vec<TreeItem>,
    pub plans: Vec<FilePlan>,
    pub plan_index: BTreeMap<(bool, String, Option<u32>, u8), usize>,
}

fn engine_tag(engine: Engine) -> u8 {
    match engine {
        Engine::Live => 0,
        Engine::Checkpoint => 1,
        Engine::Orphan => 2,
        Engine::Journal => 3,
        Engine::Carve => 4,
        Engine::Auxiliary => 5,
        Engine::Directory => 6,
        Engine::Snapshot => 7,
        Engine::Mft => 8,
    }
}

/// Check whether a file name is a safe path component when reconstructing orphan paths.
fn sanitize_component(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "unnamed".into()
    } else {
        clean
    }
}

struct NodeResolver<'a> {
    sb: &'a Superblock,
    tables: &'a mut SnapshotTables,
    orphan_nid_map: Option<&'a BTreeMap<u32, u32>>,
    block_refs: Vec<BlockRef>,
    node_refs: Vec<NodeRef>,
    seen_nids: BTreeSet<u32>,
    logical: u64,
    max_logical: u64,
    incomplete: bool,
}

impl NodeResolver<'_> {
    fn lookup_nid(&mut self, media: &mut impl Media, nid: u32) -> Option<u32> {
        if let Some(map) = self.orphan_nid_map
            && let Some(&blk) = map.get(&nid)
        {
            return Some(blk);
        }
        self.tables
            .lookup_nat(media, self.sb, nid)
            .map(|e| e.block_addr)
    }

    fn read_direct(&mut self, media: &mut impl Media, nid: u32) {
        let span = ADDRS_PER_BLOCK as u64;
        if nid == 0 || !self.seen_nids.insert(nid) || self.node_refs.len() >= MAX_NODES_PER_FILE {
            self.logical = self.logical.saturating_add(span);
            if nid != 0 {
                self.incomplete = true;
            }
            return;
        }
        let Some(blkaddr) = self.lookup_nid(media, nid) else {
            self.incomplete = true;
            self.logical = self.logical.saturating_add(span);
            return;
        };
        if blkaddr < self.sb.main_blkaddr || u64::from(blkaddr) >= self.sb.block_count {
            self.incomplete = true;
            self.logical = self.logical.saturating_add(span);
            return;
        }
        let Ok(raw) = read_block(media, blkaddr) else {
            self.incomplete = true;
            self.logical = self.logical.saturating_add(span);
            return;
        };
        self.node_refs.push(NodeRef { nid, blkaddr });
        for (ofs, blk) in node::parse_node_ptrs(&raw).into_iter().enumerate() {
            if self.logical >= self.max_logical && blk == NULL_ADDR {
                self.logical = self.logical.saturating_add(1);
                continue;
            }
            if blk != NULL_ADDR
                && blk != NEW_ADDR
                && blk != COMPRESS_ADDR
                && u64::from(blk) >= self.sb.block_count
            {
                self.incomplete = true;
            } else if self.logical < self.max_logical || blk != NULL_ADDR {
                self.block_refs.push(BlockRef {
                    logical_blk: self.logical,
                    blkaddr: blk,
                    owner_nid: nid,
                    ofs_in_node: ofs as u16,
                });
            }
            self.logical = self.logical.saturating_add(1);
        }
    }

    fn read_indirect(&mut self, media: &mut impl Media, nid: u32) {
        let span = (NIDS_PER_BLOCK as u64) * (ADDRS_PER_BLOCK as u64);
        if nid == 0 || !self.seen_nids.insert(nid) || self.node_refs.len() >= MAX_NODES_PER_FILE {
            self.logical = self.logical.saturating_add(span);
            if nid != 0 {
                self.incomplete = true;
            }
            return;
        }
        let Some(blkaddr) = self.lookup_nid(media, nid) else {
            self.incomplete = true;
            self.logical = self.logical.saturating_add(span);
            return;
        };
        let Ok(raw) = read_block(media, blkaddr) else {
            self.incomplete = true;
            self.logical = self.logical.saturating_add(span);
            return;
        };
        self.node_refs.push(NodeRef { nid, blkaddr });
        for cnid in node::parse_node_ptrs(&raw) {
            if self.logical >= self.max_logical && cnid == 0 {
                self.logical = self.logical.saturating_add(ADDRS_PER_BLOCK as u64);
                continue;
            }
            self.read_direct(media, cnid);
        }
    }
}

/// Resolve all logical data block addresses (including direct, indirect, and double-indirect nodes)
/// for `inode`. Returns `(block_refs, node_refs, map_incomplete)`.
fn resolve_inode_blocks(
    media: &mut impl Media,
    sb: &Superblock,
    inode: &F2fsInode,
    inode_blkaddr: u32,
    tables: &mut SnapshotTables,
    orphan_nid_map: Option<&BTreeMap<u32, u32>>,
) -> (Vec<BlockRef>, Vec<NodeRef>, bool) {
    let max_logical = if inode.size == 0 {
        0u64
    } else {
        inode.size.div_ceil(F2FS_BLKSIZE_U64)
    };
    let mut r = NodeResolver {
        sb,
        tables,
        orphan_nid_map,
        block_refs: Vec::new(),
        node_refs: vec![NodeRef {
            nid: inode.footer.nid,
            blkaddr: inode_blkaddr,
        }],
        seen_nids: BTreeSet::from([inode.footer.nid]),
        logical: 0,
        max_logical,
        incomplete: false,
    };

    for (idx, &blk) in inode.addrs.iter().enumerate() {
        if r.logical < r.max_logical
            || blk == COMPRESS_ADDR
            || (blk != NULL_ADDR && blk != NEW_ADDR)
        {
            if blk != NULL_ADDR
                && blk != NEW_ADDR
                && blk != COMPRESS_ADDR
                && u64::from(blk) >= r.sb.block_count
            {
                r.incomplete = true;
            } else {
                r.block_refs.push(BlockRef {
                    logical_blk: r.logical,
                    blkaddr: blk,
                    owner_nid: inode.footer.nid,
                    ofs_in_node: idx as u16,
                });
            }
        }
        r.logical = r.logical.saturating_add(1);
    }

    if r.logical < r.max_logical || inode.nids.iter().any(|&n| n != 0) {
        for &dnid in &inode.nids[0..2] {
            if r.logical >= r.max_logical && dnid == 0 {
                r.logical = r.logical.saturating_add(ADDRS_PER_BLOCK as u64);
                continue;
            }
            r.read_direct(media, dnid);
        }
        let indirect_span = (NIDS_PER_BLOCK as u64) * (ADDRS_PER_BLOCK as u64);
        for &inid in &inode.nids[2..4] {
            if r.logical >= r.max_logical && inid == 0 {
                r.logical = r.logical.saturating_add(indirect_span);
                continue;
            }
            r.read_indirect(media, inid);
        }
        let dinid = inode.nids[4];
        if dinid != 0 && r.logical < r.max_logical && r.seen_nids.insert(dinid) {
            if let Some(blkaddr) = r.lookup_nid(media, dinid)
                && let Ok(raw) = read_block(media, blkaddr)
            {
                r.node_refs.push(NodeRef {
                    nid: dinid,
                    blkaddr,
                });
                for inid in node::parse_node_ptrs(&raw) {
                    if r.logical >= r.max_logical && inid == 0 {
                        break;
                    }
                    r.read_indirect(media, inid);
                }
            } else {
                r.incomplete = true;
            }
        } else if dinid != 0 && r.logical < r.max_logical {
            r.incomplete = true;
        }
    }

    let max_l = r.max_logical;
    r.block_refs
        .retain(|br| br.logical_blk < max_l || br.blkaddr != NULL_ADDR);
    (r.block_refs, r.node_refs, r.incomplete)
}

/// Walk a directory tree from `sb.root_ino` using `tables`.
struct WalkedTree {
    items: Vec<TreeItem>,
    files: Vec<FilePlan>,
    seen_inodes: BTreeSet<u32>,
    node_blocks: BTreeSet<u32>,
    data_blocks: BTreeSet<u32>,
    encrypt_seen: bool,
    warnings: Vec<String>,
    root_ok: bool,
}

fn walk_tree(
    media: &mut impl Media,
    sb: &Superblock,
    tables: &mut SnapshotTables,
    cp_ver: u64,
    engine: Engine,
    kind: &'static str,
    confidence: &'static str,
) -> WalkedTree {
    let mut items = Vec::new();
    let mut files = Vec::new();
    let mut seen_inodes = BTreeSet::new();
    let mut node_blocks = BTreeSet::new();
    let mut data_blocks = BTreeSet::new();
    let mut encrypt_seen = false;
    let mut warnings = Vec::new();
    let mut root_ok = false;

    let flex_xattr = (sb.feature & F2FS_FEATURE_FLEXIBLE_INLINE_XATTR) != 0;
    let mut visited_dirs = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((sb.root_ino, "/".to_owned(), 0usize));

    while let Some((dir_ino, dir_path, depth)) = queue.pop_front() {
        if depth > MAX_DIR_DEPTH || visited_dirs.len() >= MAX_DIRS_VISITED {
            warnings.push("F2FS_WALK_LIMIT directory walk reached its safety bound.".into());
            break;
        }
        if !visited_dirs.insert(dir_ino) {
            continue;
        }
        let Some(nat) = tables.lookup_nat(media, sb, dir_ino) else {
            continue;
        };
        if nat.block_addr < sb.main_blkaddr || u64::from(nat.block_addr) >= sb.block_count {
            continue;
        }
        let Ok(raw) = read_block(media, nat.block_addr) else {
            continue;
        };
        let Some(dir_inode) = F2fsInode::parse(&raw, flex_xattr) else {
            continue;
        };
        if dir_inode.footer.nid != dir_ino || !dir_inode.is_dir() {
            continue;
        }
        if dir_ino == sb.root_ino {
            root_ok = true;
        }
        seen_inodes.insert(dir_ino);
        node_blocks.insert(nat.block_addr);
        if dir_inode.is_encrypted() {
            encrypt_seen = true;
            items.push(TreeItem {
                path: dir_path,
                kind: "directory",
                ino: dir_ino,
                size: dir_inode.size,
                atime: Some(dir_inode.atime),
                mtime: Some(dir_inode.mtime),
                ctime: Some(dir_inode.ctime),
                crtime: dir_inode.crtime,
                inline: dir_inode.has_inline_dentry(),
                compressed: dir_inode.is_compressed(),
                encrypted: true,
                plan_idx: None,
            });
            // Never interpret fscrypt-encrypted directory entry names as UTF-8.
            continue;
        }
        if dir_path != "/" {
            items.push(TreeItem {
                path: dir_path.clone(),
                kind: "directory",
                ino: dir_ino,
                size: dir_inode.size,
                atime: Some(dir_inode.atime),
                mtime: Some(dir_inode.mtime),
                ctime: Some(dir_inode.ctime),
                crtime: dir_inode.crtime,
                inline: dir_inode.has_inline_dentry(),
                compressed: dir_inode.is_compressed(),
                encrypted: false,
                plan_idx: None,
            });
        }

        let dentries = if dir_inode.has_inline_dentry() {
            node::parse_inline_dentries(&dir_inode.inline_payload)
        } else {
            let (brefs, nrefs, _) =
                resolve_inode_blocks(media, sb, &dir_inode, nat.block_addr, tables, None);
            for nr in nrefs {
                node_blocks.insert(nr.blkaddr);
            }
            let mut entries = Vec::new();
            for br in brefs {
                if br.blkaddr == NULL_ADDR
                    || br.blkaddr == NEW_ADDR
                    || br.blkaddr == COMPRESS_ADDR
                    || br.blkaddr < sb.main_blkaddr
                    || u64::from(br.blkaddr) >= sb.block_count
                {
                    continue;
                }
                data_blocks.insert(br.blkaddr);
                if let Ok(blk) = read_block(media, br.blkaddr) {
                    entries.extend(node::parse_dentry_block(&blk));
                }
            }
            entries
        };

        for entry in dentries {
            if files.len() >= MAX_FILES {
                warnings.push("F2FS_WALK_LIMIT file count reached its safety bound.".into());
                break;
            }
            let child_path = if dir_path == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{dir_path}/{}", entry.name)
            };
            if entry.file_type == F2FS_FT_DIR {
                queue.push_back((entry.ino, child_path, depth + 1));
                continue;
            }
            let Some(child_nat) = tables.lookup_nat(media, sb, entry.ino) else {
                continue;
            };
            if child_nat.block_addr < sb.main_blkaddr
                || u64::from(child_nat.block_addr) >= sb.block_count
            {
                continue;
            }
            let Ok(child_raw) = read_block(media, child_nat.block_addr) else {
                continue;
            };
            let Some(inode) = F2fsInode::parse(&child_raw, flex_xattr) else {
                continue;
            };
            if inode.footer.nid != entry.ino {
                continue;
            }
            seen_inodes.insert(entry.ino);
            node_blocks.insert(child_nat.block_addr);
            if inode.is_dir() {
                queue.push_back((entry.ino, child_path, depth + 1));
                continue;
            }
            if inode.is_symlink() {
                if inode.is_encrypted() {
                    encrypt_seen = true;
                }
                items.push(TreeItem {
                    path: child_path,
                    kind: "symlink",
                    ino: entry.ino,
                    size: inode.size,
                    atime: Some(inode.atime),
                    mtime: Some(inode.mtime),
                    ctime: Some(inode.ctime),
                    crtime: inode.crtime,
                    inline: inode.has_inline_data(),
                    compressed: inode.is_compressed(),
                    encrypted: inode.is_encrypted(),
                    plan_idx: None,
                });
                continue;
            }
            if !inode.is_file() {
                continue;
            }

            let encrypted = inode.is_encrypted();
            if encrypted {
                encrypt_seen = true;
            }
            let mut flags = Vec::new();
            let mut details = Vec::new();
            match engine {
                Engine::Live => {
                    details.push(format!(
                        "F2FS live file at checkpoint v{cp_ver} (inode {})",
                        entry.ino
                    ));
                }
                Engine::Checkpoint => {
                    details.push(format!(
                        "F2FS prior checkpoint v{cp_ver} (inode {})",
                        entry.ino
                    ));
                }
                _ => {
                    details.push(format!("F2FS inode {}", entry.ino));
                }
            }
            if encrypted {
                flags.push("ENCRYPT".into());
                flags.push("F2FS_ENCRYPTED".into());
                details.push(
                    "fscrypt-encrypted inode (F2FS_ENCRYPT_FL): plaintext cannot be recovered without the key."
                        .into(),
                );
            }
            let (compressed_algo, cluster_blocks, compress_csum) = if inode.is_compressed() {
                if let (Some(algo), Some(cb)) = (inode.compress_algo, inode.cluster_blocks()) {
                    flags.push(format!(
                        "F2FS_COMPRESS_{}",
                        node::compress_algo_name(algo).to_ascii_uppercase()
                    ));
                    details.push(format!(
                        "transparently compressed ({}, cluster={cb} blocks)",
                        node::compress_algo_name(algo)
                    ));
                    (Some(algo), Some(cb), inode.compress_csum_enabled())
                } else {
                    flags.push("F2FS_COMPRESS_UNSUPPORTED".into());
                    (None, None, false)
                }
            } else {
                (None, None, false)
            };
            let (inline_data, inline_data_exist, block_refs, node_refs, map_incomplete) =
                if inode.has_inline_data() {
                    flags.push("INLINE_DATA".into());
                    details.push("stored inline inside the f2fs_inode block".into());
                    (
                        Some(inode.inline_payload.clone()),
                        inode.has_data_exist(),
                        Vec::new(),
                        vec![NodeRef {
                            nid: entry.ino,
                            blkaddr: child_nat.block_addr,
                        }],
                        false,
                    )
                } else {
                    let (brefs, nrefs, inc) =
                        resolve_inode_blocks(media, sb, &inode, child_nat.block_addr, tables, None);
                    for nr in &nrefs {
                        node_blocks.insert(nr.blkaddr);
                    }
                    for br in &brefs {
                        if br.blkaddr != NULL_ADDR
                            && br.blkaddr != NEW_ADDR
                            && br.blkaddr != COMPRESS_ADDR
                            && br.blkaddr >= sb.main_blkaddr
                            && u64::from(br.blkaddr) < sb.block_count
                        {
                            data_blocks.insert(br.blkaddr);
                        }
                    }
                    (None, false, brefs, nrefs, inc)
                };

            let plan_idx = files.len();
            files.push(FilePlan {
                engine,
                kind,
                confidence,
                ino: entry.ino,
                generation: inode.generation,
                inode_blkaddr: child_nat.block_addr,
                path: child_path.clone(),
                name: entry.name,
                mode: inode.mode,
                uid: inode.uid,
                gid: inode.gid,
                size: inode.size,
                atime: Some(inode.atime),
                mtime: Some(inode.mtime),
                ctime: Some(inode.ctime),
                crtime: inode.crtime,
                inline_data,
                inline_data_exist,
                block_refs,
                node_refs,
                compressed_algo,
                cluster_blocks,
                compress_csum,
                encrypted,
                map_incomplete,
                ssa_corroborated: true,
                reused_by_live: false,
                details,
                flags,
                cp_ver,
            });
            items.push(TreeItem {
                path: child_path,
                kind: "file",
                ino: entry.ino,
                size: inode.size,
                atime: Some(inode.atime),
                mtime: Some(inode.mtime),
                ctime: Some(inode.ctime),
                crtime: inode.crtime,
                inline: inode.has_inline_data(),
                compressed: inode.is_compressed(),
                encrypted,
                plan_idx: Some(plan_idx),
            });
        }
    }

    WalkedTree {
        items,
        files,
        seen_inodes,
        node_blocks,
        data_blocks,
        encrypt_seen,
        warnings,
        root_ok,
    }
}

impl Volume {
    /// Open an F2FS volume read-only, including dual checkpoints and SSA orphan scanning.
    pub(crate) fn open(media: &mut impl Media, progress: &Progress) -> Result<Self> {
        Self::open_with_options(media, progress, true)
    }

    /// Open an F2FS volume read-only, optionally skipping the Main-area orphan node scan
    /// (used for fast `--only` targeted scans).
    pub(crate) fn open_with_options(
        media: &mut impl Media,
        _progress: &Progress,
        scan_orphans: bool,
    ) -> Result<Self> {
        let sb = Superblock::read(media)?;
        let mut cps = checkpoint::read_dual(media, &sb)?;
        let mut warnings = Vec::new();
        if sb.superblock_source != "primary" {
            warnings.push(
                "BACKUP_SUPERBLOCK the primary F2FS superblock is damaged; geometry was read from SB1 (+5120 B)."
                    .into(),
            );
        }
        if let Some(reason) = &cps.fallback_reason {
            warnings.push(format!("F2FS_CHECKPOINT_FALLBACK {reason}"));
        }
        let mut cur_tables = SnapshotTables::from_checkpoint(&cps.current);
        let mut live_walk = walk_tree(
            media,
            &sb,
            &mut cur_tables,
            cps.current.checkpoint_ver,
            Engine::Live,
            "LIVE",
            "LIVE",
        );
        if !live_walk.root_ok
            && let Some(prev_cp) = cps.previous.clone()
        {
            let mut prev_tables = SnapshotTables::from_checkpoint(&prev_cp);
            let prev_walk = walk_tree(
                media,
                &sb,
                &mut prev_tables,
                prev_cp.checkpoint_ver,
                Engine::Live,
                "LIVE",
                "LIVE",
            );
            if prev_walk.root_ok {
                let failed_pack = cps.current.pack;
                let failed_ver = cps.current.checkpoint_ver;
                let reason = format!(
                    "checkpoint pack {failed_pack} (version {failed_ver}) has corrupt or unreadable NAT/root inode pointers; recovered using intact checkpoint pack {} (version {}).",
                    prev_cp.pack, prev_cp.checkpoint_ver
                );
                warnings.push(format!("F2FS_CHECKPOINT_FALLBACK {reason}"));
                cps.fallback_from_pack = Some(failed_pack);
                cps.fallback_reason = Some(reason);
                cps.current = prev_cp;
                cps.previous = None;
                cur_tables = prev_tables;
                live_walk = prev_walk;
            }
        }
        if !cps.current.clean_unmount() {
            warnings.push(
                "F2FS_VOLUME_DIRTY the latest checkpoint does not carry CP_UMOUNT_FLAG; metadata reflects on-disk bytes as stored."
                    .into(),
            );
        }
        if cps.current.has_error_flag() {
            warnings.push("F2FS_CP_ERROR_FLAG the latest checkpoint reports an error flag.".into());
        }
        if cps.current.needs_fsck() {
            warnings.push("F2FS_CP_FSCK_NEEDED the latest checkpoint requests fsck.f2fs.".into());
        }
        let mut encrypt_seen = sb.encrypt_enabled();
        encrypt_seen |= live_walk.encrypt_seen;
        warnings.extend(live_walk.warnings);

        let mut plans = live_walk.files;
        let live_items = live_walk.items;
        let live_inodes = live_walk.seen_inodes;
        let live_node_blocks = live_walk.node_blocks;
        let live_data_blocks = live_walk.data_blocks;

        let mut live_by_path: BTreeMap<String, (u32, u64)> = BTreeMap::new();
        for p in &plans {
            live_by_path.insert(p.path.clone(), (p.ino, p.size));
        }

        let mut seen_deleted_node_blks: BTreeSet<u32> = BTreeSet::new();
        let mut seen_deleted_inodes: BTreeSet<u32> = BTreeSet::new();

        // Tier 1: Earlier valid checkpoint pack (`Engine::Checkpoint`).
        if let Some(prev_cp) = &cps.previous {
            let mut prev_tables = SnapshotTables::from_checkpoint(prev_cp);
            let prev_walk = walk_tree(
                media,
                &sb,
                &mut prev_tables,
                prev_cp.checkpoint_ver,
                Engine::Checkpoint,
                "DELETED",
                "CHECKPOINT",
            );
            encrypt_seen |= prev_walk.encrypt_seen;
            warnings.extend(prev_walk.warnings);

            for mut plan in prev_walk.files {
                let is_exact_live = live_inodes.contains(&plan.ino)
                    && live_by_path
                        .get(&plan.path)
                        .is_some_and(|&(ino, sz)| ino == plan.ino && sz == plan.size);
                if is_exact_live {
                    continue;
                }
                if live_by_path.contains_key(&plan.path) {
                    plan.kind = "PREV_VERSION";
                }
                // Check whether any node or data block has been reused by live files.
                let node_reused = plan
                    .node_refs
                    .iter()
                    .any(|nr| live_node_blocks.contains(&nr.blkaddr));
                let data_reused = plan.block_refs.iter().any(|br| {
                    br.blkaddr != NULL_ADDR
                        && br.blkaddr != NEW_ADDR
                        && br.blkaddr != COMPRESS_ADDR
                        && (live_data_blocks.contains(&br.blkaddr)
                            || live_node_blocks.contains(&br.blkaddr))
                });
                if node_reused || data_reused {
                    plan.reused_by_live = true;
                    plan.details
                        .push("one or more blocks were reused by a live file".into());
                }
                seen_deleted_node_blks.insert(plan.inode_blkaddr);
                seen_deleted_inodes.insert(plan.ino);
                plans.push(plan);
            }
        }

        // Tier 2: Uncollected `f2fs_node` inode blocks + SSA reverse map (`Engine::Orphan`).
        let mut orphan_scan_limited = false;
        if scan_orphans {
            let main_total = sb
                .main_block_end()
                .saturating_sub(u64::from(sb.main_blkaddr));
            let scan_blks = main_total.min(MAX_ORPHAN_SCAN_BLOCKS);
            if scan_blks < main_total {
                orphan_scan_limited = true;
                warnings.push(
                    "F2FS_ORPHAN_SCAN_LIMIT Main area exceeded the orphan node scan cap; later segments were not scanned."
                        .into(),
                );
            }
            let flex_xattr = (sb.feature & F2FS_FEATURE_FLEXIBLE_INLINE_XATTR) != 0;
            let mut ssa = SsaCache::default();
            // Collect non-live node blocks so orphan inodes can resolve uncollected indirect nodes.
            let mut orphan_inodes: Vec<(u32, F2fsInode)> = Vec::new();
            let mut orphan_nid_map: BTreeMap<u32, u32> = BTreeMap::new();

            for offset in 0..scan_blks {
                let Some(blkaddr) = sb.main_blkaddr.checked_add(offset as u32) else {
                    break;
                };
                if live_node_blocks.contains(&blkaddr)
                    || live_data_blocks.contains(&blkaddr)
                    || seen_deleted_node_blks.contains(&blkaddr)
                {
                    continue;
                }
                let Ok(raw) = read_block(media, blkaddr) else {
                    continue;
                };
                if raw.iter().all(|&b| b == 0) {
                    continue;
                }
                let Some(footer) = node::NodeFooter::parse(&raw) else {
                    continue;
                };
                if footer.nid == 0 || footer.ino == 0 {
                    continue;
                }
                if !footer.is_inode() {
                    if !live_inodes.contains(&footer.ino)
                        && !seen_deleted_inodes.contains(&footer.ino)
                    {
                        // Record only if SSA corroborates this block as a node block for `footer.nid`.
                        if let Some((SUM_TYPE_NODE, entry)) = ssa.lookup(media, &sb, blkaddr)
                            && entry.nid == footer.nid
                        {
                            orphan_nid_map.insert(footer.nid, blkaddr);
                        }
                    }
                    continue;
                }
                if live_inodes.contains(&footer.nid) || seen_deleted_inodes.contains(&footer.nid) {
                    continue;
                }
                let Some(inode) = F2fsInode::parse(&raw, flex_xattr) else {
                    continue;
                };
                if !inode.looks_plausible_orphan_file(sb.block_count) {
                    continue;
                }
                // Require at least the inode block's own SSA entry to identify `footer.nid` so we
                // do not report random stale zeroed/copied pages as orphan files.
                let inode_ssa_ok = ssa
                    .lookup(media, &sb, blkaddr)
                    .is_some_and(|(ety, s)| ety == SUM_TYPE_NODE && s.nid == footer.nid);
                if !inode_ssa_ok {
                    continue;
                }
                orphan_nid_map.insert(footer.nid, blkaddr);
                orphan_inodes.push((blkaddr, inode));
            }

            for (blkaddr, inode) in orphan_inodes {
                if plans.len() >= MAX_FILES {
                    break;
                }
                let encrypted = inode.is_encrypted();
                if encrypted {
                    encrypt_seen = true;
                }
                let display_name = inode
                    .name
                    .as_deref()
                    .map(sanitize_component)
                    .unwrap_or_else(|| format!("orphan_ino_{}", inode.footer.nid));
                let path = format!("/__f2fs_orphan__/{display_name}");
                let mut flags = Vec::new();
                let mut details = vec![format!(
                    "uncollected f2fs_node inode {} at block {blkaddr} corroborated by SSA",
                    inode.footer.nid
                )];
                if encrypted {
                    flags.push("ENCRYPT".into());
                    flags.push("F2FS_ENCRYPTED".into());
                    details.push(
                        "fscrypt-encrypted orphan inode (F2FS_ENCRYPT_FL): plaintext cannot be recovered without the key."
                            .into(),
                    );
                }
                let (compressed_algo, cluster_blocks, compress_csum) = if inode.is_compressed() {
                    if let (Some(algo), Some(cb)) = (inode.compress_algo, inode.cluster_blocks()) {
                        flags.push(format!(
                            "F2FS_COMPRESS_{}",
                            node::compress_algo_name(algo).to_ascii_uppercase()
                        ));
                        (Some(algo), Some(cb), inode.compress_csum_enabled())
                    } else {
                        flags.push("F2FS_COMPRESS_UNSUPPORTED".into());
                        (None, None, false)
                    }
                } else {
                    (None, None, false)
                };

                let (inline_data, inline_data_exist, block_refs, node_refs, map_incomplete) =
                    if inode.has_inline_data() {
                        flags.push("INLINE_DATA".into());
                        details
                            .push("stored inline inside the uncollected f2fs_inode block".into());
                        (
                            Some(inode.inline_payload.clone()),
                            inode.has_data_exist(),
                            Vec::new(),
                            vec![NodeRef {
                                nid: inode.footer.nid,
                                blkaddr,
                            }],
                            false,
                        )
                    } else {
                        let (brefs, nrefs, inc) = resolve_inode_blocks(
                            media,
                            &sb,
                            &inode,
                            blkaddr,
                            &mut cur_tables,
                            Some(&orphan_nid_map),
                        );
                        (None, false, brefs, nrefs, inc)
                    };

                // Verify SSA reverse pointers for EVERY non-inline data block and child node block.
                let mut ssa_corroborated = true;
                for nr in &node_refs {
                    let ok = ssa
                        .lookup(media, &sb, nr.blkaddr)
                        .is_some_and(|(ety, s)| ety == SUM_TYPE_NODE && s.nid == nr.nid);
                    if !ok {
                        ssa_corroborated = false;
                    }
                }
                let mut reused_by_live = false;
                for br in &block_refs {
                    if br.blkaddr == NULL_ADDR
                        || br.blkaddr == NEW_ADDR
                        || br.blkaddr == COMPRESS_ADDR
                    {
                        continue;
                    }
                    if live_data_blocks.contains(&br.blkaddr)
                        || live_node_blocks.contains(&br.blkaddr)
                    {
                        reused_by_live = true;
                    }
                    let ok = ssa.lookup(media, &sb, br.blkaddr).is_some_and(|(ety, s)| {
                        ety == SUM_TYPE_DATA
                            && s.nid == br.owner_nid
                            && s.ofs_in_node == br.ofs_in_node
                    });
                    if !ok {
                        ssa_corroborated = false;
                    }
                }
                if ssa_corroborated {
                    flags.push("SSA_CORROBORATED".into());
                } else {
                    flags.push("SSA_PARTIAL".into());
                    details.push(
                        "one or more data/node blocks lack matching SSA reverse entries".into(),
                    );
                }
                if reused_by_live {
                    details.push("one or more data blocks were reused by a live file".into());
                }

                plans.push(FilePlan {
                    engine: Engine::Orphan,
                    kind: "DELETED",
                    confidence: "MAPPED_ORPHAN",
                    ino: inode.footer.nid,
                    generation: inode.generation,
                    inode_blkaddr: blkaddr,
                    path,
                    name: display_name,
                    mode: inode.mode,
                    uid: inode.uid,
                    gid: inode.gid,
                    size: inode.size,
                    atime: Some(inode.atime),
                    mtime: Some(inode.mtime),
                    ctime: Some(inode.ctime),
                    crtime: inode.crtime,
                    inline_data,
                    inline_data_exist,
                    block_refs,
                    node_refs,
                    compressed_algo,
                    cluster_blocks,
                    compress_csum,
                    encrypted,
                    map_incomplete,
                    ssa_corroborated,
                    reused_by_live,
                    details,
                    flags,
                    cp_ver: inode.footer.cp_ver,
                });
            }
        }

        if encrypt_seen {
            warnings.push(
                "F2FS_ENCRYPTED one or more files or directories use fscrypt encryption (F2FS_ENCRYPT_FL / F2FS_FEATURE_ENCRYPT). Encrypted payloads cannot be decrypted without the key."
                    .into(),
            );
        }

        let mut plan_index = BTreeMap::new();
        for (i, p) in plans.iter().enumerate() {
            plan_index.insert(
                (
                    p.engine == Engine::Live,
                    p.path.clone(),
                    Some(p.ino),
                    engine_tag(p.engine),
                ),
                i,
            );
        }

        Ok(Self {
            sb,
            cps,
            encrypt_seen,
            orphan_scan_limited,
            warnings,
            live_items,
            plans,
            plan_index,
        })
    }

    /// Build all candidates (live + previous checkpoint + SSA-corroborated orphans).
    pub(crate) fn candidates(
        &self,
        media: &mut impl Media,
        progress: &Progress,
    ) -> Result<Vec<Candidate>> {
        self.candidates_filtered(media, progress, &[])
    }

    /// Build candidates matching `only` (empty matches all).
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
            "f2fs_candidates",
            "Checking F2FS candidates",
            selected.len() as u64,
        )?;
        let mut rows = Vec::with_capacity(selected.len());
        for plan in selected {
            let ev = plan.make_event();
            rows.push(self.stream_plan(media, plan, ev, &mut progress.watch(std::io::sink()))?);
            phase.advance()?;
        }
        Ok(rows)
    }

    /// Stream one candidate matching `event` (used by `dump`, `grep`, and TUI preview).
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let idx = self
            .plan_index
            .get(&(
                event.is_live(),
                event.path.clone(),
                event.ino,
                engine_tag(event.evidence.engine),
            ))
            .copied()
            .ok_or_else(|| invalid("F2FS candidate is not present on this volume"))?;
        let plan = self
            .plans
            .get(idx)
            .ok_or_else(|| invalid("F2FS candidate index out of range"))?;
        self.stream_plan(media, plan, event, out)
    }

    fn stream_plan(
        &self,
        media: &mut impl Media,
        plan: &FilePlan,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let mut hash = forensics::hashes::MultiHasher::new();
        let mut damage: Vec<[u64; 2]> = Vec::new();
        let mut nonzero = false;
        let mut saw_real_data_block = false;
        let is_live = plan.engine == Engine::Live;
        let max_size = media.len().saturating_mul(2).max(16 << 20);
        let effective_size = plan.size.min(max_size);
        let size_capped = plan.size > max_size;
        if size_capped {
            damage.push([effective_size, plan.size]);
            event.evidence.flags.push("IMPLAUSIBLE_FILE_SIZE".into());
            event.evidence.details.push(format!(
                "Claimed file size ({} bytes) exceeds plausible sparse bound ({max_size} bytes)",
                plan.size
            ));
        }

        // Encrypted files are never guessed or passed off as plaintext.
        if plan.encrypted {
            let mut left = effective_size;
            let zeros = vec![0u8; (effective_size.min(64 << 10)) as usize];
            while left > 0 {
                let n = left.min(zeros.len() as u64) as usize;
                let chunk = zeros.get(..n).unwrap_or_default();
                hash.update(chunk);
                out.write_all(chunk)?;
                left -= n as u64;
            }
            if plan.size > 0 && !size_capped {
                damage.push([0, plan.size]);
            } else if size_capped && effective_size > 0 {
                damage.insert(0, [0, effective_size]);
            }
            event.status = if is_live { "PARTIAL" } else { "UNVERIFIED" }.into();
            let digests = hash.finalize();
            let mut cand = Candidate {
                event,
                free_block_ratio: if is_live { 0.0 } else { 1.0 },
                damaged_ranges: damage,
                content_sha256: digests.sha256.clone(),
                content_sha1: None,
                content_md5: None,
                entropy: None,
                mime: None,
                yara_matches: Vec::new(),
            };
            forensics::enrich_candidate(&mut cand, digests);
            return Ok(cand);
        }

        let mut push_bytes = |bytes: &[u8]| -> Result<()> {
            if !nonzero && bytes.iter().any(|&b| b != 0) {
                nonzero = true;
            }
            hash.update(bytes);
            out.write_all(bytes)?;
            Ok(())
        };

        let mut decode_failed = false;

        if let Some(inline) = &plan.inline_data {
            saw_real_data_block = plan.inline_data_exist;
            let need = usize::try_from(effective_size).unwrap_or(inline.len());
            if !plan.inline_data_exist {
                let zeros = vec![0u8; need.min(F2FS_BLKSIZE)];
                let mut left = effective_size;
                while left > 0 {
                    let n = left.min(zeros.len() as u64) as usize;
                    push_bytes(zeros.get(..n).unwrap_or_default())?;
                    left -= n as u64;
                }
            } else {
                let avail = inline.len().min(need);
                if avail > 0 {
                    push_bytes(inline.get(..avail).unwrap_or_default())?;
                }
                if (avail as u64) < effective_size {
                    let missing = effective_size - avail as u64;
                    damage.push([avail as u64, effective_size]);
                    let zeros = vec![0u8; (missing.min(F2FS_BLKSIZE_U64)) as usize];
                    let mut left = missing;
                    while left > 0 {
                        let n = left.min(zeros.len() as u64) as usize;
                        push_bytes(zeros.get(..n).unwrap_or_default())?;
                        left -= n as u64;
                    }
                }
            }
        } else {
            let mut by_lblk: BTreeMap<u64, u32> = BTreeMap::new();
            for br in &plan.block_refs {
                by_lblk.insert(br.logical_blk, br.blkaddr);
            }
            let total_blks = if effective_size == 0 {
                0u64
            } else {
                effective_size.div_ceil(F2FS_BLKSIZE_U64)
            };
            let cluster_sz = plan.cluster_blocks.unwrap_or(1) as u64;
            let mut lblk = 0u64;
            while lblk < total_blks {
                let start_addr = by_lblk.get(&lblk).copied().unwrap_or(NULL_ADDR);
                if let Some(algo) = plan.compressed_algo
                    && cluster_sz > 1
                    && start_addr == COMPRESS_ADDR
                {
                    let cluster_end_blk = lblk.saturating_add(cluster_sz).min(total_blks);
                    let expected_blks = usize::try_from(cluster_end_blk - lblk).unwrap_or(0);
                    let expected_bytes = expected_blks.saturating_mul(F2FS_BLKSIZE);
                    let mut raw_cluster = Vec::new();
                    let mut cluster_ok = true;
                    for slot in 1..cluster_sz {
                        let addr = by_lblk.get(&(lblk + slot)).copied().unwrap_or(NULL_ADDR);
                        if addr == NULL_ADDR || addr == NEW_ADDR || addr == COMPRESS_ADDR {
                            break;
                        }
                        if addr < self.sb.main_blkaddr || u64::from(addr) >= self.sb.block_count {
                            cluster_ok = false;
                            break;
                        }
                        match read_block(media, addr) {
                            Ok(blk) => {
                                saw_real_data_block = true;
                                raw_cluster.extend_from_slice(&blk);
                            }
                            Err(_) => {
                                cluster_ok = false;
                                break;
                            }
                        }
                    }
                    let byte_start = lblk.saturating_mul(F2FS_BLKSIZE_U64);
                    let byte_end = cluster_end_blk
                        .saturating_mul(F2FS_BLKSIZE_U64)
                        .min(effective_size);
                    let emit_len =
                        usize::try_from(byte_end.saturating_sub(byte_start)).unwrap_or(0);
                    if cluster_ok && !raw_cluster.is_empty() {
                        match node::decompress_cluster(
                            algo,
                            &raw_cluster,
                            expected_bytes,
                            plan.compress_csum,
                        ) {
                            Ok(decoded) => {
                                push_bytes(decoded.get(..emit_len).unwrap_or_default())?;
                            }
                            Err(code) => {
                                decode_failed = true;
                                if !event.evidence.flags.iter().any(|f| f == code) {
                                    event.evidence.flags.push(code.to_owned());
                                }
                                damage.push([byte_start, byte_end]);
                                let zeros = vec![0u8; emit_len];
                                push_bytes(&zeros)?;
                            }
                        }
                    } else {
                        decode_failed = true;
                        damage.push([byte_start, byte_end]);
                        let zeros = vec![0u8; emit_len];
                        push_bytes(&zeros)?;
                    }
                    lblk = cluster_end_blk;
                    continue;
                }

                // Regular direct block (or sparse hole).
                let byte_start = lblk.saturating_mul(F2FS_BLKSIZE_U64);
                let byte_end = byte_start
                    .saturating_add(F2FS_BLKSIZE_U64)
                    .min(effective_size);
                let emit_len = usize::try_from(byte_end.saturating_sub(byte_start)).unwrap_or(0);
                if start_addr == NULL_ADDR || start_addr == NEW_ADDR {
                    let zeros = vec![0u8; emit_len];
                    push_bytes(&zeros)?;
                } else if start_addr < self.sb.main_blkaddr
                    || u64::from(start_addr) >= self.sb.block_count
                {
                    damage.push([byte_start, byte_end]);
                    let zeros = vec![0u8; emit_len];
                    push_bytes(&zeros)?;
                } else {
                    match read_block(media, start_addr) {
                        Ok(blk) => {
                            saw_real_data_block = true;
                            push_bytes(blk.get(..emit_len).unwrap_or_default())?;
                        }
                        Err(_) => {
                            damage.push([byte_start, byte_end]);
                            let zeros = vec![0u8; emit_len];
                            push_bytes(&zeros)?;
                        }
                    }
                }
                lblk = lblk.saturating_add(1);
            }
        }

        let impaired = media.impaired();
        let status = if is_live {
            if impaired || decode_failed || plan.map_incomplete || !damage.is_empty() {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if impaired {
            "UNVERIFIED"
        } else if plan.size > 0 && saw_real_data_block && !nonzero && damage.is_empty() {
            "TRIMMED_SUSPECT"
        } else if decode_failed
            || plan.map_incomplete
            || plan.reused_by_live
            || !damage.is_empty()
            || (plan.engine == Engine::Orphan && !plan.ssa_corroborated)
        {
            "PARTIAL"
        } else {
            "VERIFIED"
        };
        event.status = status.to_owned();
        if status != "VERIFIED" && !is_live {
            event.trusted = false;
        }
        let digests = hash.finalize();
        let mut candidate = Candidate {
            event,
            free_block_ratio: if is_live {
                0.0
            } else if plan.reused_by_live {
                0.5
            } else {
                1.0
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

    /// Build `inspect --live-tree` rows with SHA-256 digests and honest encryption/compression tags.
    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::with_capacity(self.live_items.len());
        for item in &self.live_items {
            let (sha256, problem) = if item.encrypted {
                (None, Some("F2FS_ENCRYPTED".to_owned()))
            } else if let Some(idx) = item.plan_idx
                && let Some(plan) = self.plans.get(idx)
            {
                let ev = plan.make_event();
                let cand = self.stream_plan(media, plan, ev, &mut std::io::sink())?;
                if cand.event.evidence.flags.iter().any(|f| {
                    f.starts_with("F2FS_COMPRESS_")
                        && f != "F2FS_COMPRESS_LZ4"
                        && f != "F2FS_COMPRESS_ZSTD"
                }) {
                    let prob = cand
                        .event
                        .evidence
                        .flags
                        .iter()
                        .find(|f| {
                            f.starts_with("F2FS_COMPRESS_")
                                && f.as_str() != "F2FS_COMPRESS_LZ4"
                                && f.as_str() != "F2FS_COMPRESS_ZSTD"
                        })
                        .cloned();
                    (None, prob)
                } else {
                    (Some(cand.content_sha256), None)
                }
            } else {
                (None, None)
            };
            out.push(LiveEntry {
                path: item.path.clone(),
                kind: item.kind,
                ino: item.ino,
                size: item.size,
                atime: item.atime,
                mtime: item.mtime,
                ctime: item.ctime,
                crtime: item.crtime,
                sha256,
                inline: item.inline.then_some(true),
                compressed: item.compressed.then_some(true),
                encrypted: item.encrypted.then_some(true),
                problem,
            });
        }
        Ok(out)
    }

    /// JSON metadata report attached to `necrofs inspect`.
    pub(crate) fn report(&self) -> Value {
        json!({
            "filesystem": "f2fs",
            "version": format!("{}.{}", self.sb.major_ver, self.sb.minor_ver),
            "label": self.sb.label,
            "uuid": self.sb.uuid_string,
            "block_size": self.sb.block_size,
            "block_count": self.sb.block_count,
            "blocks_per_segment": self.sb.blocks_per_seg,
            "segment_count": self.sb.segment_count,
            "segment_count_ckpt": self.sb.segment_count_ckpt,
            "segment_count_sit": self.sb.segment_count_sit,
            "segment_count_nat": self.sb.segment_count_nat,
            "segment_count_ssa": self.sb.segment_count_ssa,
            "segment_count_main": self.sb.segment_count_main,
            "segment0_blkaddr": self.sb.segment0_blkaddr,
            "cp_blkaddr": self.sb.cp_blkaddr,
            "sit_blkaddr": self.sb.sit_blkaddr,
            "nat_blkaddr": self.sb.nat_blkaddr,
            "ssa_blkaddr": self.sb.ssa_blkaddr,
            "main_blkaddr": self.sb.main_blkaddr,
            "root_ino": self.sb.root_ino,
            "node_ino": self.sb.node_ino,
            "meta_ino": self.sb.meta_ino,
            "superblock_source": self.sb.superblock_source,
            "features": self.sb.feature_names(),
            "encrypt_enabled": self.sb.encrypt_enabled(),
            "fscrypt_files_present": self.encrypt_seen,
            "checkpoint": self.cps.current.summary(),
            "previous_checkpoint": self.cps.previous.as_ref().map(|c| c.summary()),
            "checkpoint_fallback_from": self.cps.fallback_from_pack,
            "live_entries": self.live_items.len(),
            "deleted_candidates": self.plans.iter().filter(|p| p.engine != Engine::Live).count(),
            "journal": true,
        })
    }
}
