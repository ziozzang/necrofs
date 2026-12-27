//! Walk the directory tree of a FAT or exFAT volume with bounded work.
//!
//! Every directory is read at most once (by its first cluster), depth and entry counts are
//! capped, and a directory that cannot be read becomes a warning instead of an error.
//! Deleted folders are entered too: their first cluster is read when it is still free and
//! still looks like a directory, and everything listed there counts as deleted.
use super::{
    Kind, Media,
    boot::Geometry,
    dir, exfat,
    table::{Bits, Stop, Table},
};
use crate::error::{Error, Result};
use std::collections::VecDeque;

/// Deepest folder level entered.
const MAX_DEPTH: usize = 128;
/// Folders read in one walk.
const MAX_DIRS: usize = 262_144;
/// Files and folders kept in one walk.
pub(super) const MAX_NODES: usize = 1_000_000;
/// Largest directory read. FAT allows 65,536 entries of 32 bytes.
const MAX_FAT_DIR: u64 = 65_536 * 32;
const MAX_EXFAT_DIR: u64 = 64 << 20;
/// Warnings of one kind written out one by one before they are only counted.
const MAX_LISTED: usize = 20;

/// A file or folder as its directory entry describes it.
#[derive(Clone)]
pub(crate) struct Node {
    pub path: String,
    pub at: Option<u64>,
    /// The entry is deleted, or a folder above it is.
    pub deleted: bool,
    /// The entry itself is marked deleted.
    pub own_deleted: bool,
    /// It was listed in a deleted folder.
    pub parent_deleted: bool,
    pub directory: bool,
    pub first_cluster: u32,
    pub size: u64,
    pub valid: u64,
    pub no_fat_chain: bool,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub crtime: Option<i64>,
    pub utc: bool,
    pub name_whole: bool,
    pub name_note: String,
}

pub(crate) struct Tree {
    pub live: Vec<Node>,
    pub deleted: Vec<Node>,
    pub label: Option<String>,
    pub warnings: Vec<String>,
    /// Clusters of live directories.
    pub directory_clusters: Vec<(u32, u32)>,
    pub bitmaps: Vec<exfat::Stream>,
    pub upcase: Option<exfat::Stream>,
    /// Folders read.
    pub directories: usize,
    /// A bound stopped the walk early.
    pub limited: bool,
}

#[derive(Clone, Copy)]
enum Loc {
    /// FAT12/16 root directory area.
    Fixed(u64, u64),
    /// A chain in the FAT, at most this many bytes.
    Chain(u32, u64),
    /// Consecutive clusters.
    Run(u32, u64),
}

struct Job {
    loc: Loc,
    path: String,
    depth: usize,
    /// The folder itself, or one above it, is deleted.
    deleted: bool,
}

/// Bytes of one directory and where each piece came from.
pub(super) struct Read {
    pub bytes: Vec<u8>,
    /// (index in `bytes`, byte offset in the range, length)
    pub pieces: Vec<(usize, u64, usize)>,
    pub runs: Vec<(u32, u32)>,
    pub stop: Option<Stop>,
    pub disagree: bool,
    pub truncated: bool,
}

impl Read {
    pub(super) fn offset(&self, index: usize) -> Option<u64> {
        self.pieces
            .iter()
            .find(|(start, _, len)| index >= *start && index < start + len)
            .and_then(|(start, at, _)| at.checked_add((index - start) as u64))
    }
}

/// Read a run of clusters or a FAT chain into memory, at most `cap` bytes.
/// Where each piece of a buffer was read: (index in the buffer, byte offset, length).
pub(super) type Pieces = Vec<(usize, u64, usize)>;

pub(crate) fn read_clusters(
    media: &mut impl Media,
    g: &Geometry,
    runs: &[(u32, u32)],
    cap: u64,
) -> Result<(Vec<u8>, Pieces, bool)> {
    let cluster = u64::from(g.cluster_bytes);
    let mut bytes = Vec::new();
    let mut pieces = Vec::new();
    let mut truncated = false;
    for &(first, count) in runs {
        let Some(at) = g.cluster_offset(first) else {
            continue;
        };
        let room = cap.saturating_sub(bytes.len() as u64);
        let mut len = u64::from(count).saturating_mul(cluster);
        if len > room {
            len = room;
            truncated = true;
        }
        if at.checked_add(len).is_none_or(|e| e > media.len()) {
            truncated = true;
            len = media.len().saturating_sub(at).min(len) / cluster * cluster;
        }
        if len == 0 {
            continue;
        }
        let start = bytes.len();
        let size = usize::try_from(len).map_err(|_| super::invalid("directory too large"))?;
        bytes.resize(start + size, 0);
        if let Some(out) = bytes.get_mut(start..) {
            media.read(at, out)?;
        }
        pieces.push((start, at, size));
        if truncated {
            break;
        }
    }
    Ok((bytes, pieces, truncated))
}

fn read_dir(media: &mut impl Media, g: &Geometry, table: &Table, loc: Loc) -> Result<Read> {
    let cluster = u64::from(g.cluster_bytes).max(1);
    match loc {
        Loc::Fixed(at, len) => {
            let bytes = super::read_vec(media, at, len, MAX_FAT_DIR)?;
            let size = bytes.len();
            Ok(Read {
                bytes,
                pieces: vec![(0, at, size)],
                runs: Vec::new(),
                stop: None,
                disagree: false,
                truncated: false,
            })
        }
        Loc::Chain(first, cap) => {
            let chain = table.chain(g, first, cap.div_ceil(cluster).max(1));
            let (bytes, pieces, truncated) = read_clusters(media, g, &chain.runs, cap)?;
            Ok(Read {
                bytes,
                pieces,
                runs: chain.runs,
                stop: (chain.stop != Stop::End).then_some(chain.stop),
                disagree: chain.disagree,
                truncated,
            })
        }
        Loc::Run(first, len) => {
            let count = len.div_ceil(cluster).max(1);
            let last = u64::from(first) + count - 1;
            let count = if last > u64::from(g.clusters) + 1 {
                (u64::from(g.clusters) + 2).saturating_sub(u64::from(first))
            } else {
                count
            };
            let runs = vec![(first, u32::try_from(count).unwrap_or(0))];
            let (bytes, pieces, truncated) = read_clusters(media, g, &runs, len.max(cluster))?;
            Ok(Read {
                bytes,
                pieces,
                runs,
                stop: None,
                disagree: false,
                truncated,
            })
        }
    }
}

/// Counted warnings: the first few are written out, the rest only counted.
#[derive(Default)]
struct Notes {
    lines: Vec<String>,
    counts: std::collections::BTreeMap<&'static str, usize>,
}

impl Notes {
    fn add(&mut self, code: &'static str, text: String) {
        let n = self.counts.entry(code).or_default();
        *n += 1;
        if *n <= MAX_LISTED {
            self.lines.push(format!("{code} {text}"));
        }
    }
    fn finish(mut self) -> Vec<String> {
        for (code, n) in self.counts {
            if n > MAX_LISTED {
                self.lines.push(format!(
                    "{code} {} more like this were not listed one by one.",
                    n - MAX_LISTED
                ));
            }
        }
        self.lines
    }
}

/// Only a read that went past the range or met a structural problem becomes a warning;
/// an unplugged disk and output errors still end the command.
fn soft<T>(r: Result<T>) -> Result<std::result::Result<T, String>> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(Error::Invalid(m)) => Ok(Err(m)),
        Err(e) => Err(e),
    }
}

/// Walk from the root. `upcase` checks exFAT name hashes; it is read by the caller from
/// the root directory first.
pub(crate) fn walk(
    media: &mut impl Media,
    g: &Geometry,
    table: &Table,
    upcase: &exfat::Upcase,
    used: &dyn Fn(u32) -> bool,
    progress: &mut dyn FnMut(usize) -> Result<()>,
) -> Result<Tree> {
    let mut tree = Tree {
        live: Vec::new(),
        deleted: Vec::new(),
        label: None,
        warnings: Vec::new(),
        directory_clusters: Vec::new(),
        bitmaps: Vec::new(),
        upcase: None,
        directories: 0,
        limited: false,
    };
    let mut notes = Notes::default();
    let cap = if g.kind == Kind::Exfat {
        MAX_EXFAT_DIR
    } else {
        MAX_FAT_DIR
    };
    let root = match g.kind {
        Kind::Fat12 | Kind::Fat16 => Loc::Fixed(g.root_offset, g.root_bytes),
        _ => Loc::Chain(g.root_cluster, cap),
    };
    let mut visited = Bits::new(g.entries());
    if let Loc::Chain(c, _) = root {
        visited.set(c as usize);
    }
    let mut queue = VecDeque::from([Job {
        loc: root,
        path: String::new(),
        depth: 0,
        deleted: false,
    }]);
    let mut nodes = 0usize;
    while let Some(job) = queue.pop_front() {
        if tree.directories >= MAX_DIRS || nodes >= MAX_NODES {
            tree.limited = true;
            notes.add(
                "FAT_WALK_LIMIT",
                format!(
                    "the walk stopped after {} folders and {nodes} entries; folders not read remain unlisted.",
                    tree.directories
                ),
            );
            break;
        }
        tree.directories += 1;
        progress(tree.directories)?;
        let shown = if job.path.is_empty() { "/" } else { &job.path };
        let read = match soft(read_dir(media, g, table, job.loc))? {
            Ok(r) => r,
            Err(why) => {
                notes.add(
                    "FAT_DIRECTORY_UNREADABLE",
                    format!("folder {shown} could not be read: {why}"),
                );
                continue;
            }
        };
        if let Some(stop) = read.stop {
            notes.add(
                stop.code(),
                format!("the cluster chain of folder {shown} ends abnormally; only what was reachable was read."),
            );
        }
        if read.disagree {
            notes.add(
                "FAT_COPIES_DISAGREE",
                format!("the FAT copies differ along the chain of folder {shown}."),
            );
        }
        if read.truncated {
            notes.add(
                "FAT_DIRECTORY_TRUNCATED",
                format!("folder {shown} is larger than the bound or runs past the volume; the rest was not read."),
            );
        }
        if !job.deleted {
            tree.directory_clusters.extend(&read.runs);
        }
        let offset = |i: usize| read.offset(i);
        let mut children: Vec<Node> = Vec::new();
        if g.kind == Kind::Exfat {
            let listing = exfat::parse(&read.bytes, &offset, upcase);
            if job.depth == 0 && !job.deleted {
                tree.label = listing.label.clone();
                tree.bitmaps = listing.bitmaps.clone();
                tree.upcase = listing.upcase;
            }
            if listing.broken_sets > 0 && !job.deleted {
                notes.add(
                    "EXFAT_ENTRY_SET_BROKEN",
                    format!(
                        "{} entry sets in folder {shown} do not have the secondary entries they announce and were skipped.",
                        listing.broken_sets
                    ),
                );
            }
            for e in listing.entries {
                children.push(Node {
                    path: format!("{}/{}", job.path, e.name),
                    at: e.at,
                    deleted: job.deleted || e.deleted,
                    own_deleted: e.deleted,
                    parent_deleted: job.deleted,
                    directory: e.directory,
                    first_cluster: e.first_cluster,
                    size: e.size,
                    valid: e.valid,
                    no_fat_chain: e.no_fat_chain,
                    atime: e.atime,
                    mtime: e.mtime,
                    crtime: e.crtime,
                    utc: e.utc,
                    name_whole: e.name_whole,
                    name_note: e.name_note,
                });
            }
        } else {
            let listing = dir::parse(&read.bytes, &offset);
            if job.depth == 0 && !job.deleted && listing.label.is_some() {
                tree.label = listing.label.clone();
            }
            if job.deleted && !listing.has_dots {
                notes.add(
                    "FAT_DELETED_FOLDER_REUSED",
                    format!("the first cluster of deleted folder {shown} no longer starts with . and ..; its entries were not used."),
                );
                continue;
            }
            for e in listing.entries {
                let first = if g.kind == Kind::Fat32 {
                    e.first_cluster
                } else {
                    e.first_cluster & 0xffff
                };
                children.push(Node {
                    path: format!("{}/{}", job.path, e.name),
                    at: e.at,
                    deleted: job.deleted || e.deleted,
                    own_deleted: e.deleted,
                    parent_deleted: job.deleted,
                    directory: e.directory,
                    first_cluster: first,
                    size: e.size,
                    valid: e.size,
                    no_fat_chain: false,
                    atime: e.atime,
                    mtime: e.mtime,
                    crtime: e.crtime,
                    utc: false,
                    name_whole: e.name_whole,
                    name_note: e.name_note,
                });
            }
        }
        for child in children {
            if nodes >= MAX_NODES {
                tree.limited = true;
                break;
            }
            nodes += 1;
            if child.directory {
                enter(
                    g,
                    used,
                    &mut queue,
                    &mut visited,
                    &mut notes,
                    &child,
                    job.depth,
                    cap,
                );
            }
            if child.deleted {
                tree.deleted.push(child);
            } else {
                tree.live.push(child);
            }
        }
    }
    tree.warnings = notes.finish();
    Ok(tree)
}

#[allow(clippy::too_many_arguments)]
fn enter(
    g: &Geometry,
    used: &dyn Fn(u32) -> bool,
    queue: &mut VecDeque<Job>,
    visited: &mut Bits,
    notes: &mut Notes,
    child: &Node,
    depth: usize,
    cap: u64,
) {
    let first = child.first_cluster;
    if !g.valid(first) {
        if !child.deleted {
            notes.add(
                "FAT_CHAIN_OUT_OF_RANGE",
                format!(
                    "folder {} names cluster {first}, which is outside the volume.",
                    child.path
                ),
            );
        }
        return;
    }
    if depth + 1 > MAX_DEPTH {
        notes.add(
            "FAT_WALK_LIMIT",
            format!(
                "folder {} is nested deeper than {MAX_DEPTH} levels and was not read.",
                child.path
            ),
        );
        return;
    }
    if visited.set(first as usize) {
        if !child.deleted {
            notes.add(
                "FAT_DIRECTORY_LOOP",
                format!(
                    "folder {} starts at cluster {first}, which another folder already uses; it was not read again.",
                    child.path
                ),
            );
        }
        return;
    }
    let loc = if child.deleted {
        // Deleted folders: the FAT chain is gone (FAT) or undefined (exFAT). Read the
        // recorded run of an exFAT folder, otherwise only the first cluster.
        if used(first) {
            notes.add(
                "FAT_DELETED_FOLDER_REUSED",
                format!("the first cluster of deleted folder {} is in use again; its entries were not used.", child.path),
            );
            return;
        }
        if g.kind == Kind::Exfat && child.no_fat_chain {
            Loc::Run(first, child.size.min(cap))
        } else {
            Loc::Run(first, u64::from(g.cluster_bytes))
        }
    } else if g.kind == Kind::Exfat && child.no_fat_chain {
        Loc::Run(first, child.size.min(cap))
    } else {
        Loc::Chain(first, cap)
    };
    queue.push_back(Job {
        loc,
        path: child.path.clone(),
        depth: depth + 1,
        deleted: child.deleted,
    });
}
