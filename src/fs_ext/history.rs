//! Join journal inode versions to directory evidence at the same point in time.
use super::{
    attributes::Attributes,
    dirent,
    jbd2::{self, Journal},
    layout::*,
    live::timestamp,
    mapping::{self, Run},
    naming::NameStatus,
    superblock::Superblock,
    volume::{Volume, invalid},
};
use crate::{error::Result, safety::reader::BlockReader};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Serialize)]
pub(crate) struct Version {
    pub ino: u32,
    pub seq: u32,
    pub jblk: u32,
    #[serde(skip)]
    table_block: u64,
    pub generation: u32,
    pub mode: u16,
    pub attributes: Attributes,
    pub uid: u32,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub crtime: Option<i64>,
    pub dtime: u32,
    pub links: u16,
    #[serde(default)]
    pub flags: u32,
    pub runs: Vec<Run>,
    pub csum_ok: Option<bool>,
    pub trusted: bool,
    #[serde(skip)]
    order: usize,
}
#[derive(Serialize)]
pub(crate) struct Name {
    pub dir_fs_block: u64,
    pub dir_ino: u32,
    pub seq: u32,
    pub ino: u32,
    pub name: String,
    pub file_type: u8,
    pub csum_ok: Option<bool>,
    #[serde(skip)]
    order: usize,
    #[serde(skip)]
    trusted: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Engine {
    Journal,
    Orphan,
    Carve,
    Auxiliary,
    /// A surviving FAT or exFAT directory entry (crate::fs_fat). No journal is involved.
    Directory,
    /// An APFS point-in-time snapshot (crate::fs_mac::apfs). Highest APFS evidence tier.
    Snapshot,
    /// An earlier APFS container checkpoint (crate::fs_mac::apfs). High evidence tier.
    Checkpoint,
    /// Currently existing (non-deleted) regular file read directly without mounting.
    Live,
    /// An NTFS MFT record (crate::fs_ntfs), optionally corroborated by $UsnJrnl or $LogFile.
    Mft,
}

#[derive(Clone, Serialize, serde::Deserialize)]
pub(crate) struct OrphanMap {
    pub map_block: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumed_prefix_blocks: Option<u32>,
    pub journal_seq: Option<u32>,
    pub logical_start: u64,
}

#[derive(Clone, Serialize, serde::Deserialize)]
pub(crate) struct Evidence {
    pub engine: Engine,
    #[serde(default)]
    pub name_status: NameStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub name_hypotheses: Vec<super::naming::Hypothesis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphan_map: Option<OrphanMap>,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub size_known: bool,
    #[serde(default)]
    pub size_exact: bool,
    #[serde(default)]
    pub variables: Vec<String>,
    /// Plain sentences on how the file was found: FAT and exFAT entry evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// Live files that now use clusters this file needs (FAT and exFAT).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reused_by: Vec<String>,
}

#[derive(Serialize, serde::Deserialize, Clone)]
pub(crate) struct Event {
    #[serde(default)]
    pub attributes: Option<Attributes>,
    pub ino: Option<u32>,
    pub generation: Option<u32>,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crtime: Option<i64>,
    pub uid: Option<u32>,
    pub deleted_at: Option<u32>,
    pub deleted_seq: Option<u32>,
    pub commit_time: Option<u64>,
    pub name: String,
    pub path: String,
    pub name_evidence: Vec<String>,
    pub runs: Vec<Run>,
    pub kind: String,
    pub status: String,
    pub trusted: bool,
    #[serde(flatten)]
    pub evidence: Evidence,
}
impl Event {
    /// True when this event describes a currently existing (non-deleted) file.
    pub(crate) fn is_live(&self) -> bool {
        self.kind == "LIVE" || self.evidence.engine == Engine::Live
    }
    /// Require a trusted journal identity and deletion interval before checking file bytes.
    pub(crate) fn has_verified_provenance(&self) -> bool {
        self.evidence.engine == Engine::Journal
            && self.evidence.name_status == NameStatus::Verified
            && !self.name_evidence.is_empty()
            && self.trusted
            && self.ino.is_some()
            && self.generation.is_some()
            && self.deleted_seq.is_some()
            && self.deleted_at.is_some()
    }
    pub(crate) fn mark_read_error(&mut self) {
        self.trusted = false;
        if self.evidence.name_status == NameStatus::Verified {
            self.evidence.name_status = NameStatus::Estimated;
        }
        if self.is_live() {
            self.status = "PARTIAL".into();
        } else if self.status != "PARTIAL" {
            self.status = "UNVERIFIED".into();
        }
    }
}

pub(crate) struct History {
    pub replayed_blocks: usize,
    pub journal: Journal,
    pub versions: Vec<Version>,
    pub names: Vec<Name>,
    pub events: Vec<Event>,
    pub clues: super::naming::Clues,
}
fn size(b: &[u8]) -> Result<u64> {
    Ok((u64::from(le32(b, I_SIZE_HI)?) << 32) | u64::from(le32(b, I_SIZE_LO)?))
}

fn live_event_from_inode(
    vol: &mut Volume<'_>,
    ino: u32,
    path: String,
    b: &[u8],
    warnings: &mut Vec<String>,
) -> Result<Option<Event>> {
    let mode = le16(b, I_MODE)?;
    let links = le16(b, I_LINKS)?;
    if mode & 0xf000 != 0x8000 || links == 0 {
        return Ok(None);
    }
    let flags = le32(b, I_FLAGS)?;
    if flags & (0x10000000 | 0x800 | 4) != 0 {
        warnings.push(format!("UNSUPPORTED_INODE {ino}"));
        return Ok(None);
    }
    let file_size = size(b)?;
    let runs = if file_size > 0 {
        match mapping::runs(vol, b, file_size, flags) {
            Ok(runs) => runs,
            Err(crate::error::Error::Invalid(why)) => {
                warnings.push(format!("EXTENT_TREE_INCOMPLETE {ino}: {why}"));
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
    } else {
        Vec::new()
    };
    let name = path.rsplit('/').next().unwrap_or("").to_string();
    let attrs = Attributes::read(b)?;
    let atime = Some(timestamp(b, I_ATIME, I_ATIME_EXTRA)?);
    let mtime = Some(timestamp(b, I_MTIME, I_MTIME_EXTRA)?);
    let ctime = Some(timestamp(b, I_CTIME, I_CTIME_EXTRA)?);
    let crtime = attrs
        .crtime
        .is_some()
        .then(|| timestamp(b, I_CRTIME, I_CRTIME_EXTRA))
        .transpose()?;
    Ok(Some(Event {
        attributes: Some(attrs),
        ino: Some(ino),
        generation: Some(le32(b, I_GENERATION)?),
        size: file_size,
        atime,
        mtime,
        ctime,
        crtime,
        uid: Some(u32::from(le16(b, I_UID)?) | (u32::from(le16(b, I_UID_HI)?) << 16)),
        deleted_at: None,
        deleted_seq: None,
        commit_time: None,
        name,
        name_evidence: vec![path.clone()],
        path,
        runs,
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
            flags: Vec::new(),
            size_known: true,
            size_exact: true,
            variables: Vec::new(),
            details: Vec::new(),
            reused_by: Vec::new(),
        },
    }))
}

fn lookup_exact_live(
    vol: &mut Volume<'_>,
    only: &[String],
    warnings: &mut Vec<String>,
) -> Result<Vec<Event>> {
    let mut out = Vec::new();
    let mut seen_inos = BTreeSet::new();
    let typed = vol.fs.incompat & 2 != 0;
    for raw in only {
        let norm = crate::match_path::normalize_path(raw);
        let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        let mut cur_ino = 2u32;
        let mut matched = true;
        let mut last_record = Vec::new();
        let mut resolved = String::new();
        for (depth, part) in parts.iter().enumerate() {
            let dir_rec = vol.inode(cur_ino)?;
            if le16(&dir_rec, I_MODE)? & 0xf000 != 0x4000 {
                matched = false;
                break;
            }
            let dir_size = size(&dir_rec)?;
            let dir_flags = le32(&dir_rec, I_FLAGS)?;
            let mut found = None;
            let part_nfc = crate::fs_mac::compose_unicode_nfc(part);
            'runs: for r in mapping::runs(vol, &dir_rec, dir_size, dir_flags)? {
                if r.unwritten {
                    continue;
                }
                for n in r.physical..r.physical + r.length {
                    let bytes = vol.block(n)?;
                    let entries =
                        dirent::typed_entries(&bytes, vol.fs.block_size, typed, vol.fs.inodes)?;
                    for (child, name, _) in entries {
                        if name == *part
                            || (!part.is_ascii()
                                && crate::fs_mac::compose_unicode_nfc(&name) == part_nfc)
                        {
                            found = Some((child, name));
                            break 'runs;
                        }
                    }
                }
            }
            let Some((child, name)) = found else {
                matched = false;
                break;
            };
            resolved.push('/');
            resolved.push_str(&name);
            let record = vol.inode(child)?;
            cur_ino = child;
            if depth + 1 == parts.len() {
                last_record = record;
            }
        }
        if matched
            && seen_inos.insert(cur_ino)
            && let Some(ev) = live_event_from_inode(vol, cur_ino, resolved, &last_record, warnings)?
        {
            out.push(ev);
        }
    }
    Ok(out)
}

fn current_dirs(
    vol: &mut Volume<'_>,
    clues: &mut super::naming::Clues,
    scan_names: bool,
    warnings: &mut Vec<String>,
    mut collect_live: Option<(&[String], &mut Vec<Event>)>,
) -> Result<(BTreeMap<u32, String>, BTreeMap<u64, u32>)> {
    let mut paths = BTreeMap::new();
    let mut owners = BTreeMap::new();
    let mut seen_live = BTreeSet::new();
    let mut queue = VecDeque::from([(2u32, String::new())]);
    while let Some((ino, path)) = queue.pop_front() {
        if paths.insert(ino, path.clone()).is_some() {
            return Err(invalid("cycle in current directory tree"));
        }
        let b = vol.inode(ino)?;
        for r in mapping::runs(vol, &b, size(&b)?, le32(&b, I_FLAGS)?)? {
            if r.unwritten {
                continue;
            }
            for n in r.physical..r.physical + r.length {
                owners.insert(n, ino);
                let bytes = vol.block(n)?;
                let typed = vol.fs.incompat & 2 != 0;
                let entries =
                    dirent::typed_entries(&bytes, vol.fs.block_size, typed, vol.fs.inodes)?;
                if scan_names && !clues.directory_entries_full() {
                    let source = format!("directory inode {ino}, block {n}, slack");
                    let slack = dirent::slack(&bytes, typed, vol.fs.inodes);
                    super::naming::optional_trace(
                        clues
                            .directory_names
                            .numbered_siblings(vol, &entries, &slack, &source),
                        || warnings.push(format!("UNREADABLE_NAME_TRACE {ino}")),
                    )?;
                    for (child, name) in slack {
                        clues.add_directory_entry(child, None, name, &source);
                    }
                }
                for (child, name, _) in entries {
                    let record = vol.inode(child)?;
                    let mode = le16(&record, I_MODE)? & 0xf000;
                    let full_path = format!("{path}/{name}");
                    if mode == 0x8000 {
                        if let Some((only, ref mut live_out)) = collect_live
                            && seen_live.insert(child)
                            && crate::match_path::only_matches(only, &full_path, false)
                            && let Some(ev) = live_event_from_inode(
                                vol,
                                child,
                                full_path.clone(),
                                &record,
                                warnings,
                            )?
                        {
                            live_out.push(ev);
                        }
                        if scan_names && super::naming::interesting(&name) {
                            let flags = le32(&record, I_FLAGS)?;
                            let size = size(&record)?;
                            if flags & (0x10000000 | 0x800 | 4) == 0
                                && size <= 65536
                                && size > 0
                                && clues.reserve_trace(&name, size)
                            {
                                let trace = mapping::runs(vol, &record, size, flags)
                                    .and_then(|runs| super::naming::sample(vol, &runs, size, true));
                                if let Some(bytes) = super::naming::optional_trace(trace, || {
                                    warnings.push(format!("UNREADABLE_NAME_TRACE {child}"));
                                })? {
                                    clues.trace(&full_path, &bytes, size);
                                }
                            }
                        }
                    }
                    if mode == 0x4000 {
                        queue.push_back((child, full_path))
                    }
                }
            }
        }
    }
    Ok((paths, owners))
}
type ParentNames<'a> = BTreeMap<u32, Vec<&'a Name>>;

fn parents_by_inode(names: &[Name]) -> ParentNames<'_> {
    let mut parents = ParentNames::new();
    for n in names.iter().filter(|n| n.trusted) {
        parents.entry(n.ino).or_default().push(n);
    }
    parents
}

fn paths_at(
    ino: u32,
    order: usize,
    parents: &ParentNames<'_>,
    current: &BTreeMap<u32, String>,
    active: &mut BTreeSet<u32>,
    visited: &mut BTreeMap<(u32, usize), usize>,
) -> Option<String> {
    if ino == 2 {
        return Some(String::new());
    }
    let depth = active.len();
    if depth >= 128
        || active.contains(&ino)
        || visited
            .get(&(ino, order))
            .is_some_and(|&prior| prior <= depth)
    {
        return None;
    }
    visited.insert((ino, order), depth);
    #[cfg(test)]
    PATH_VISITS.with(|n| n.set(n.get() + 1));
    active.insert(ino);
    let path = parents
        .get(&ino)
        .and_then(|names| {
            let end = names.partition_point(|n| n.order <= order);
            names[..end].iter().rev().find_map(|n| {
                paths_at(n.dir_ino, n.order, parents, current, active, visited)
                    .map(|p| format!("{p}/{}", n.name))
            })
        })
        .or_else(|| current.get(&ino).cloned());
    active.remove(&ino);
    path
}

type Copies<'a> = BTreeMap<u64, Vec<(usize, &'a [u8])>>;

fn versions(
    vol: &mut Volume<'_>,
    j: &Journal,
    tables: &BTreeMap<u64, u32>,
    copies: &Copies<'_>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Version>> {
    let mut out = Vec::new();
    let per = vol.fs.block_size / u32::from(vol.fs.inode_size);
    for (order, tx) in j.transactions.iter().enumerate() {
        for copy in &tx.copies {
            let Some((&base, &first_ino)) = tables.range(..=copy.fs_block).next_back() else {
                continue;
            };
            let Some(local) = (copy.fs_block - base).checked_mul(u64::from(per)) else {
                continue;
            };
            if local >= u64::from(vol.fs.inodes_per_group) {
                continue;
            }
            for (slot, b) in copy
                .bytes
                .chunks_exact(usize::from(vol.fs.inode_size))
                .enumerate()
            {
                let ino = u64::from(first_ino) + local + slot as u64;
                if ino > u64::from(vol.fs.inodes) {
                    break;
                }
                let mode = le16(b, I_MODE)?;
                if !matches!(mode & 0xf000, 0x4000 | 0x8000) {
                    continue;
                }
                let size = size(b)?;
                let flags = le32(b, I_FLAGS)?;
                let mut trusted = tx.committed && copy.csum_ok != Some(false);
                let mut runs = Vec::new();
                if flags & (0x10000000 | 0x800 | 4) != 0 {
                    trusted = false;
                    warnings.push(format!("UNSUPPORTED_INODE {ino}"));
                } else if size > 0 && (ino == 2 || ino >= 11) {
                    let lookup = |n| {
                        copies
                            .get(&n)
                            .and_then(|v| v.iter().rev().find(|(idx, _)| *idx <= order))
                            .map(|(_, b)| *b)
                    };
                    match mapping::mapped(vol, b, size, flags, Some(&lookup)) {
                        Ok((map, incomplete)) => {
                            runs = map;
                            if incomplete {
                                trusted = false;
                                warnings.push(format!("EXTENT_TREE_INCOMPLETE {ino}"));
                            }
                        }
                        Err(crate::error::Error::Invalid(s)) => {
                            trusted = false;
                            warnings.push(format!("EXTENT_TREE_INCOMPLETE {ino}: {s}"));
                        }
                        Err(e) => return Err(e),
                    }
                }
                let attrs = Attributes::read(b)?;
                let crtime = attrs
                    .crtime
                    .is_some()
                    .then(|| timestamp(b, I_CRTIME, I_CRTIME_EXTRA))
                    .transpose()?;
                out.push(Version {
                    ino: ino as u32,
                    seq: tx.seq,
                    jblk: copy.jblk,
                    table_block: copy.fs_block,
                    generation: le32(b, I_GENERATION)?,
                    mode,
                    attributes: attrs,
                    uid: u32::from(le16(b, I_UID)?) | (u32::from(le16(b, I_UID_HI)?) << 16),
                    size,
                    atime: timestamp(b, I_ATIME, I_ATIME_EXTRA)?,
                    mtime: timestamp(b, I_MTIME, I_MTIME_EXTRA)?,
                    ctime: timestamp(b, I_CTIME, I_CTIME_EXTRA)?,
                    crtime,
                    dtime: le32(b, I_DTIME)?,
                    links: le16(b, I_LINKS)?,
                    flags,
                    runs,
                    csum_ok: copy.csum_ok,
                    trusted,
                    order,
                });
            }
        }
    }
    Ok(out)
}

fn events(
    vol: &mut Volume<'_>,
    j: &Journal,
    versions: &[Version],
    names: &[Name],
    current: &BTreeMap<u32, String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Event>> {
    let mut groups: BTreeMap<(u32, u32), Vec<&Version>> = BTreeMap::new();
    for v in versions
        .iter()
        .filter(|v| v.mode & 0xf000 == 0x8000 && v.ino >= 11)
    {
        groups.entry((v.ino, v.generation)).or_default().push(v)
    }
    // A failed table checksum can erase the inode number's mode or generation.
    // Track the home block independently of the records decoded from its bytes.
    let mut bad_tables: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (order, tx) in j.transactions.iter().enumerate() {
        for copy in &tx.copies {
            if copy.class == "inode_table" && copy.csum_ok == Some(false) {
                bad_tables.entry(copy.fs_block).or_default().push(order);
            }
        }
    }
    let mut out = Vec::new();
    let parents = parents_by_inode(names);
    let reliable_journal = !j.warnings.iter().any(|w| {
        w.starts_with("INVALID_TRANSACTION ")
            || matches!(
                w.as_str(),
                "BAD_RANGES"
                    | "JOURNAL_LOCATION_INFERRED"
                    | "UNSUPPORTED_JOURNAL_COMPAT"
                    | "FAST_COMMIT"
            )
    });
    for ((ino, generation), vs) in groups {
        let b = vol.inode_record(ino, false)?;
        let live = le32(&b, I_GENERATION)? == generation
            && le16(&b, I_LINKS)? > 0
            && le16(&b, I_MODE)? & 0xf000 == 0x8000;
        let live_map = if live {
            mapping::runs(vol, &b, size(&b)?, le32(&b, I_FLAGS)?)?
        } else {
            Vec::new()
        };
        // A live inode may still have a distinct historical mapping to salvage.
        let historical = |v: &&Version| v.links != 0 && (!live || v.runs != live_map);
        let mut linked = vs.iter().rev().copied().filter(historical);
        let Some(latest) = linked.next() else {
            continue;
        };
        if latest.size == 0 {
            continue;
        }
        let death = vs.iter().copied().find(|n| {
            n.order >= latest.order && n.links == 0 && n.size == 0 && n.dtime != 0 && n.trusted
        });
        let end = death.map_or(latest.order, |n| n.order);
        // Keep the latest partial map. When every extent is lost, an older
        // mapped copy can still provide bytes, but cannot establish success.
        let v = if latest.runs.is_empty() {
            let Some(older) = linked.find(|v| !v.runs.is_empty()) else {
                continue;
            };
            warnings.push(format!(
                "OLDER_INODE_COPY {ino} seq {} (latest {})",
                older.seq, latest.seq
            ));
            older
        } else {
            latest
        };
        let birth = versions
            .iter()
            .filter(|n| n.ino == ino && n.generation != generation && n.order < v.order)
            .map(|n| n.order + 1)
            .max()
            .unwrap_or(0);
        let first_known = vs
            .iter()
            .find(|v| v.trusted && v.links > 0 && v.order >= birth);
        let mut name_hypotheses = Vec::new();
        let mut paths = Vec::new();
        let mut matched_basename = false;
        for n in names
            .iter()
            .rev()
            .filter(|n| n.ino == ino && n.trusted && n.order >= birth && n.order <= end)
        {
            if let Some(parent) = paths_at(
                n.dir_ino,
                n.order,
                &parents,
                current,
                &mut BTreeSet::new(),
                &mut BTreeMap::new(),
            ) {
                let path = format!("{parent}/{}", n.name);
                if !paths.contains(&path) {
                    let matched = first_known.is_some_and(|v| v.order <= n.order);
                    if paths.is_empty() {
                        matched_basename = matched;
                    }
                    name_hypotheses.push(super::naming::Hypothesis::new(
                        &n.name,
                        if matched { 1 } else { 2 },
                        if matched { 0.98 } else { 0.85 },
                        &path,
                    ));
                    paths.push(path)
                }
            }
        }
        let path = paths
            .first()
            .cloned()
            .unwrap_or_else(|| format!("/inode-{ino}-{generation}"));
        let name = path.rsplit('/').next().unwrap_or("").to_string();
        let table_uncertain = bad_tables.get(&latest.table_block).is_some_and(|orders| {
            let at = orders.partition_point(|&order| order < latest.order);
            orders.get(at).is_some_and(|&order| order <= end)
        });
        // Linked copies matching the live map are skipped when choosing a
        // historical candidate. A later such copy (including truncate to
        // zero) still ends the lifetime of the selected historical mapping.
        let superseded = vs
            .iter()
            .any(|n| n.links != 0 && n.order > latest.order && n.order <= end);
        let orphan_interval = vs.iter().any(|n| {
            n.order >= latest.order
                && n.order <= end
                && n.links == 0
                && (n.dtime == 0 || n.size != 0 || !n.trusted)
        });
        let trusted = death.is_some()
            && !superseded
            && !orphan_interval
            && !table_uncertain
            && reliable_journal
            && latest.trusted
            && !latest.runs.is_empty()
            && matched_basename;
        out.push(Event {
            attributes: Some(v.attributes.clone()),
            ino: Some(ino),
            generation: Some(generation),
            uid: Some(v.uid),
            evidence: Evidence {
                engine: Engine::Journal,
                name_status: if matched_basename
                    && reliable_journal
                    && latest.trusted
                    && !table_uncertain
                {
                    NameStatus::Verified
                } else if !paths.is_empty() {
                    NameStatus::Estimated
                } else {
                    NameStatus::Fallback
                },
                git_oid: None,
                name_hypotheses,
                duplicate_group: None,
                orphan_map: None,
                confidence: "EXACT_EXTENT".into(),
                size_known: true,
                size_exact: true,
                flags: Vec::new(),
                variables: Vec::new(),
                details: Vec::new(),
                reused_by: Vec::new(),
            },
            size: v.size,
            atime: Some(v.atime),
            mtime: Some(v.mtime),
            ctime: Some(v.ctime),
            crtime: v.crtime,
            deleted_at: death.map(|n| n.dtime),
            deleted_seq: death.map(|n| n.seq),
            commit_time: death.and_then(|n| j.transactions.get(n.order)?.commit_time),
            runs: v.runs.clone(),
            kind: if live { "PREV_VERSION" } else { "DELETED" }.into(),
            status: "UNVERIFIED".into(),
            trusted,
            name,
            path,
            name_evidence: paths,
        });
    }
    Ok(out)
}

/// Read historical metadata and resolve candidates without modifying source blocks.
pub(crate) fn read(
    reader: &mut BlockReader,
    fs: &Superblock,
    progress: &crate::progress::Progress,
) -> Result<History> {
    read_with_names(reader, fs, false, super::Effort::Full, progress)
}

/// Resolve journal events against the replayed metadata and optionally collect inference clues.
/// Also collects currently existing (`LIVE`) regular files so listing and recovery handle both.
pub(crate) fn read_with_names(
    reader: &mut BlockReader,
    fs: &Superblock,
    scan_names: bool,
    effort: super::Effort,
    progress: &crate::progress::Progress,
) -> Result<History> {
    read_filtered(reader, fs, scan_names, effort, &[], progress)
}

/// Targeted fast metadata + JBD2 journal read matching only `only` patterns.
/// Exact paths use direct component lookup when no committed journal transactions need walking.
pub(crate) fn read_targeted(
    reader: &mut BlockReader,
    fs: &Superblock,
    only: &[String],
    progress: &crate::progress::Progress,
) -> Result<History> {
    read_filtered(reader, fs, false, super::Effort::Quick, only, progress)
}

fn read_filtered(
    reader: &mut BlockReader,
    fs: &Superblock,
    scan_names: bool,
    effort: super::Effort,
    only: &[String],
    progress: &crate::progress::Progress,
) -> Result<History> {
    let mut vol = Volume::bootstrap(reader, fs)?;
    let mut journal = if fs.compat & 4 == 0 && !fs.needs_recovery {
        Journal::absent()
    } else {
        jbd2::scan(&mut vol, effort, progress)?
    };
    let mut live_events = Vec::new();
    let mut warnings = Vec::new();
    if effort == super::Effort::Quick && !journal.transactions.iter().any(|t| t.committed) {
        let replayed_blocks = super::install_replay(&mut vol, &journal)?;
        if !only.is_empty() && only.iter().all(|p| crate::match_path::is_exact_path(p)) {
            live_events = lookup_exact_live(&mut vol, only, &mut warnings)?;
        } else {
            let mut clues = super::naming::Clues::default();
            current_dirs(
                &mut vol,
                &mut clues,
                false,
                &mut warnings,
                Some((only, &mut live_events)),
            )?;
        }
        journal.warnings.extend(vol.take_notes());
        journal.warnings.extend(warnings);
        if vol.has_read_errors() {
            for event in &mut live_events {
                event.mark_read_error();
            }
            journal.note_read_error();
        }
        return Ok(History {
            journal,
            replayed_blocks,
            events: live_events,
            names: Vec::new(),
            versions: Vec::new(),
            clues: Default::default(),
        });
    }
    let replayed_blocks = super::install_replay(&mut vol, &journal)?;
    let mut tables = BTreeMap::new();
    let mut bitmaps = BTreeMap::new();
    let mut groups = progress.phase("metadata_groups", "Reading metadata groups", fs.groups)?;
    for number in 0..fs.groups {
        let g = vol.group(number)?;
        let first = number
            .checked_mul(u64::from(fs.inodes_per_group))
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| invalid("group inode range overflow"))?;
        if first <= u64::from(fs.inodes) {
            tables.insert(g.inode_table, first as u32);
        }
        bitmaps.insert(g.block_bitmap, "block_bitmap");
        bitmaps.insert(g.inode_bitmap, "inode_bitmap");
        groups.set(number + 1)?;
    }
    // Every descriptor was read once. Report the backup copies that stood in for damage.
    journal.warnings.extend(vol.take_notes());
    let mut clues = super::naming::Clues::default();
    let (current, owners) = current_dirs(
        &mut vol,
        &mut clues,
        scan_names,
        &mut warnings,
        Some((only, &mut live_events)),
    )?;
    let mut copies = Copies::new();
    for (order, tx) in journal
        .transactions
        .iter()
        .enumerate()
        .filter(|(_, t)| t.committed)
    {
        for c in &tx.copies {
            if c.csum_ok != Some(false) {
                copies
                    .entry(c.fs_block)
                    .or_default()
                    .push((order, &c.bytes));
            }
        }
    }
    let versions = versions(&mut vol, &journal, &tables, &copies, &mut warnings)?;
    // A directory record has no generation field. Only bind a name to an
    // inode observed live in the very same committed journal transaction.
    let mut live_generations = BTreeMap::new();
    if scan_names {
        for v in &versions {
            if v.trusted && v.mode & 0xf000 == 0x8000 && v.links > 0 && v.dtime == 0 {
                live_generations.insert((v.order, v.ino), v.generation);
            }
        }
    }
    let mut names = Vec::new();
    let itable_len = (u64::from(fs.inodes_per_group) * u64::from(fs.inode_size))
        .div_ceil(u64::from(fs.block_size));
    for (order, tx) in journal.transactions.iter_mut().enumerate() {
        for c in &mut tx.copies {
            let b = &c.bytes;
            if let Some(&kind) = bitmaps.get(&c.fs_block) {
                c.class = kind
            } else if tables
                .range(..=c.fs_block)
                .next_back()
                .is_some_and(|(&base, _)| c.fs_block - base < itable_len)
            {
                c.class = "inode_table"
            } else if let Ok(entries) =
                dirent::typed_entries(b, fs.block_size, fs.incompat & 2 != 0, fs.inodes)
            {
                c.class = "directory";
                let owner = versions
                    .iter()
                    .rev()
                    .filter(|v| v.order <= order && v.mode & 0xf000 == 0x4000 && v.trusted)
                    .find(|v| {
                        v.runs
                            .iter()
                            .any(|r| c.fs_block >= r.physical && c.fs_block - r.physical < r.length)
                    })
                    .map(|v| v.ino)
                    .or_else(|| {
                        (b.get(8..9) == Some(b".") && b.get(6) == Some(&1))
                            .then(|| le32(b, 0).ok())
                            .flatten()
                    })
                    .or_else(|| owners.get(&c.fs_block).copied());
                if let Some(dir_ino) = owner {
                    for (ino, name, file_type) in entries {
                        if tx.committed
                            && c.csum_ok != Some(false)
                            && file_type <= 1
                            && !clues.directory_entries_full()
                            && let Some(&generation) = live_generations.get(&(order, ino))
                        {
                            clues.add_directory_entry(ino, Some(generation), name.clone(), &format!(
                                "journal sequence {}, directory inode {dir_ino}, block {}, live entry and inode generation {generation}", tx.seq, c.fs_block));
                        }
                        names.push(Name {
                            dir_fs_block: c.fs_block,
                            dir_ino,
                            seq: tx.seq,
                            ino,
                            name,
                            file_type,
                            csum_ok: c.csum_ok,
                            order,
                            trusted: tx.committed && c.csum_ok != Some(false),
                        })
                    }
                }
            } else if le16(b, 0)? == 0xf30a && usize::from(le16(b, 4)?) == (b.len() - 12) / 12 {
                c.class = "extent"
            } else if b
                .as_chunks::<4>()
                .0
                .iter()
                .map(|p| u32::from_le_bytes(*p))
                .filter(|n| *n != 0)
                .try_fold((0u32, 0usize), |(last, count), n| {
                    (u64::from(n) < fs.block_count && n >= last).then_some((n, count + 1))
                })
                .is_some_and(|(_, count)| count >= 2)
            {
                c.class = "possible_indirect"
            }
        }
    }
    journal.warnings.append(&mut warnings);
    let mut events = events(
        &mut vol,
        &journal,
        &versions,
        &names,
        &current,
        &mut warnings,
    )?;
    if !only.is_empty() {
        events.retain(|e| crate::match_path::only_matches(only, &e.path, false));
    }
    events.extend(live_events);
    journal.warnings.extend(warnings);
    journal.warnings.sort();
    journal.warnings.dedup();
    let mut by_deletion = BTreeMap::<u32, Vec<&mut Event>>::new();
    for e in &mut events {
        if let Some(seq) = e.deleted_seq {
            by_deletion.entry(seq).or_default().push(e);
        }
    }
    let mut later = BTreeMap::new();
    for t in journal.transactions.iter().rev().filter(|t| t.committed) {
        for e in by_deletion.remove(&t.seq).into_iter().flatten() {
            if let Some(reason) = later_allocation_warning(&mut vol, &e.runs, &later)? {
                e.trusted = false;
                journal
                    .warnings
                    .push(format!("{reason} {}", e.ino.unwrap_or_default()));
            }
        }
        for c in t.copies.iter().filter(|c| c.class == "block_bitmap") {
            if c.csum_ok == Some(false) {
                later.insert(c.fs_block, LaterAllocations::Unreadable);
            } else if let LaterAllocations::Seen(bits) = later
                .entry(c.fs_block)
                .or_insert_with(|| LaterAllocations::Seen(vec![0; c.bytes.len()]))
            {
                for (seen, current) in bits.iter_mut().zip(&c.bytes) {
                    *seen |= current;
                }
            }
        }
    }
    // A read can fail during the ring scan, inode lookup or later bitmap checks.
    if vol.has_read_errors() {
        for event in &mut events {
            event.mark_read_error();
        }
        journal.note_read_error();
    }
    Ok(History {
        clues,
        replayed_blocks,
        journal,
        versions,
        names,
        events,
    })
}

enum LaterAllocations {
    Unreadable,
    Seen(Vec<u8>),
}

fn later_allocation_warning(
    vol: &mut Volume<'_>,
    runs: &[Run],
    later: &BTreeMap<u64, LaterAllocations>,
) -> Result<Option<&'static str>> {
    if later.is_empty() {
        return Ok(None);
    }
    for run in runs {
        for block in run.physical..run.physical + run.length {
            let index = block
                .checked_sub(vol.fs.first_data_block.into())
                .ok_or_else(|| invalid("block before data area"))?;
            let per = u64::from(vol.fs.blocks_per_group);
            let bitmap = vol.group(index / per)?.block_bitmap;
            let bit = index % per;
            match later.get(&bitmap) {
                Some(LaterAllocations::Unreadable) => return Ok(Some("LATER_BITMAP_CHECKSUM")),
                Some(LaterAllocations::Seen(bits))
                    if bits
                        .get((bit / 8) as usize)
                        .is_some_and(|v| v & (1 << (bit % 8)) != 0) =>
                {
                    return Ok(Some("POST_DELETION_ALLOCATION"));
                }
                _ => (),
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
thread_local! { static PATH_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn damaged_live_trace_bitmap_preserves_directory_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("volume.img");
        assert!(
            std::process::Command::new("zstd")
                .args(["-qd", "tests/fixtures/images/F1/before.img.zst", "-o"])
                .arg(&image)
                .status()
                .unwrap()
                .success()
        );
        let mut reader = BlockReader::open(&image, &image.metadata().unwrap()).unwrap();
        let fs = Superblock::read(&mut reader).unwrap();
        let mut vol = Volume::bootstrap(&mut reader, &fs).unwrap();
        let descriptor = u64::from(fs.first_data_block) + 1;
        let mut bytes = vol.block(descriptor).unwrap();
        bytes[BG_BLOCK_BITMAP..BG_BLOCK_BITMAP + 4].fill(0xff);
        vol.install(BTreeMap::from([(descriptor, bytes)]));
        let mut warnings = Vec::new();
        let (paths, _) =
            current_dirs(&mut vol, &mut Default::default(), true, &mut warnings, None).unwrap();
        assert!(paths.values().any(|p| p == "/study"));
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("UNREADABLE_NAME_TRACE "))
        );
    }

    #[test]
    fn bad_journal_sector_invalidates_history() {
        use crate::safety::reader::BadRange;
        let dir = tempfile::tempdir_in(".").unwrap();
        let image = dir.path().join("source.img");
        assert!(
            std::process::Command::new("zstd")
                .args(["-qd", "tests/fixtures/images/F3/deleted.img.zst", "-o"])
                .arg(&image)
                .status()
                .unwrap()
                .success()
        );
        let mut reader = BlockReader::open(&image, &image.metadata().unwrap()).unwrap();
        let fs = Superblock::read(&mut reader).unwrap();
        let slot = std::process::Command::new("/usr/sbin/debugfs")
            .args(["-R", "bmap <8> 12"])
            .arg(&image)
            .output()
            .unwrap();
        let block = std::str::from_utf8(&slot.stdout)
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap();
        reader.bad_ranges.push(BadRange {
            offset: block * u64::from(fs.block_size),
            length: 512,
        });
        let history = read(&mut reader, &fs, &crate::progress::Progress::new(false)).unwrap();
        assert!(!history.events.is_empty());
        assert!(history.events.iter().all(|e| !e.trusted));
        assert!(history.journal.warnings.iter().any(|w| w == "BAD_RANGES"));
    }

    #[test]
    fn shared_directory_ancestry_is_searched_once() {
        let mut names = Vec::new();
        // A missing directory is referenced by two names at each of three levels.
        for ino in 10..13 {
            for name in ["a", "b"] {
                names.push(Name {
                    dir_fs_block: 0,
                    dir_ino: ino + 1,
                    seq: 1,
                    ino,
                    name: name.into(),
                    file_type: 2,
                    csum_ok: None,
                    order: 1,
                    trusted: true,
                });
            }
        }
        PATH_VISITS.with(|n| n.set(0));
        assert_eq!(
            paths_at(
                10,
                1,
                &parents_by_inode(&names),
                &BTreeMap::new(),
                &mut BTreeSet::new(),
                &mut BTreeMap::new()
            ),
            None
        );
        assert_eq!(PATH_VISITS.with(|n| n.get()), 4);
    }
}
