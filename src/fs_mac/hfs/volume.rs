//! High-level HFS+ / HFSX volume model: live tree, hard link resolution, resource forks,
//! journal-backed deleted file recovery, allocation bitmap reuse checks, and streaming.
use super::{
    AllocationBitmap, VolumeHeader,
    catalog::{self, CatalogSnapshot, ExtentsMap, FileRecord},
    journal::{self, JournalScan},
    open_volume_header,
};
use crate::error::Result;
use crate::forensics;
use crate::fs_ext::{
    NameStatus, Run,
    history::{Engine, Event, Evidence},
    recovery::Candidate,
};
use crate::fs_mac::{Media, invalid, layout::hfs as L, read_vec};
use crate::progress::Progress;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Write,
};

const MAX_OWNERS: usize = 8;

/// One live file or resource fork reported by `inspect --live-tree`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveEntry {
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hard_link_inode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_fork_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Internal plan for one deleted (or previous-version) HFS+ fork recovered from the journal.
struct Plan {
    path: String,
    name: String,
    file_id: u32,
    size: u64,
    atime: Option<i64>,
    mtime: Option<i64>,
    ctime: Option<i64>,
    crtime: Option<i64>,
    uid: u32,
    batch_index: u32,
    trusted: bool,
    is_resource_fork: bool,
    is_prev_version: bool,
    extents_complete: bool,
    hard_link_target: Option<u32>,
    runs: Vec<Run>,
    flags: Vec<String>,
    details: Vec<String>,
}

pub(crate) struct Volume {
    pub header: VolumeHeader,
    pub catalog: CatalogSnapshot,
    pub extents: ExtentsMap,
    pub allocation: AllocationBitmap,
    pub journal: JournalScan,
    pub warnings: Vec<String>,
    /// Live block -> path of live file/special owner (only for blocks wanted by candidates).
    owners: HashMap<u32, String>,
    plans: Vec<Plan>,
    /// Live `iNode<N>` records inside `\0\0\0\0HFS+ Private Data` keyed by `N`.
    pub private_inodes: BTreeMap<u32, FileRecord>,
    /// Journal `iNode<N>` records keyed by `N` (for recovering deleted hard-linked files).
    pub journal_private_inodes: BTreeMap<u32, FileRecord>,
}

impl Volume {
    /// Open an HFS+ or HFSX volume read-only, load its allocation bitmap, extents overflow tree,
    /// catalog tree, and scan the full journal ring.
    pub(crate) fn open(media: &mut impl Media, progress: &Progress) -> Result<Self> {
        let mut warnings = Vec::new();
        let header = open_volume_header(media, &mut warnings)?;
        if !header.unmounted_cleanly {
            warnings.push(
                "NEEDS_RECOVERY the HFS+ volume header indicates it was not unmounted cleanly."
                    .into(),
            );
        }
        let alloc_extents: Vec<(u32, u32)> = header
            .allocation_file
            .extents
            .iter()
            .copied()
            .filter(|&(_, c)| c > 0)
            .collect();
        let allocation = AllocationBitmap::read(media, &header, &alloc_extents)?;
        let extents = catalog::read_extents_tree(media, &header, &mut warnings)?;
        let mut phase = progress.phase("hfs_catalog", "Reading HFS+ catalog", 1)?;
        let (catalog, cat_extents) =
            catalog::read_catalog_tree(media, &header, &extents, &mut warnings)?;
        phase.set(1)?;

        let mut jphase = progress.phase("hfs_journal", "Reading HFS+ journal", 1)?;
        let journal = journal::scan(media, &header, &cat_extents, catalog.header.node_size)?;
        jphase.set(1)?;
        warnings.extend(journal.warnings.iter().cloned());

        // Merge journal overflow extents strictly as fallback for deleted files.
        let mut private_inodes = BTreeMap::new();
        let mut journal_private_inodes = BTreeMap::new();
        let priv_dir_id = catalog
            .folders
            .values()
            .find(|f| f.parent_id == L::CNID_ROOT_FOLDER && f.name == L::PRIVATE_DATA_DIR)
            .map(|f| f.folder_id);
        for f in &catalog.files {
            if Some(f.parent_id) == priv_dir_id
                && let Some(num) = f
                    .name
                    .strip_prefix("iNode")
                    .and_then(|s| s.parse::<u32>().ok())
            {
                private_inodes.insert(num, f.clone());
            }
        }
        let j_priv_dir_id = priv_dir_id.or_else(|| {
            journal
                .folder_records
                .values()
                .find(|f| f.parent_id == L::CNID_ROOT_FOLDER && f.name == L::PRIVATE_DATA_DIR)
                .map(|f| f.folder_id)
        });
        for (_, _, f) in &journal.file_records {
            if Some(f.parent_id) == j_priv_dir_id
                && let Some(num) = f
                    .name
                    .strip_prefix("iNode")
                    .and_then(|s| s.parse::<u32>().ok())
            {
                journal_private_inodes.insert(num, f.clone());
            }
        }

        let mut vol = Self {
            header,
            catalog,
            extents,
            allocation,
            journal,
            warnings,
            owners: HashMap::new(),
            plans: Vec::new(),
            private_inodes,
            journal_private_inodes,
        };
        vol.build_plans(priv_dir_id, j_priv_dir_id);
        vol.index_live_owners();
        Ok(vol)
    }

    fn build_plans(&mut self, live_priv_dir: Option<u32>, j_priv_dir: Option<u32>) {
        // Index live files by file_id.
        let mut live_by_id: HashMap<u32, &FileRecord> = HashMap::new();
        for f in &self.catalog.files {
            live_by_id.insert(f.file_id, f);
        }
        let mut combined_extents = self.extents.clone();
        combined_extents.merge_fallback(&self.journal.extents_map);

        // Keep the latest journal observation per (file_id) that differs from live or is absent.
        let mut latest_by_id: BTreeMap<u32, (u32, bool, &FileRecord)> = BTreeMap::new();
        for (batch_idx, trusted, rec) in &self.journal.file_records {
            // Skip internal private data directory records (hard links resolve them).
            if Some(rec.parent_id) == live_priv_dir || Some(rec.parent_id) == j_priv_dir {
                continue;
            }
            if rec.parent_id == L::CNID_ROOT_FOLDER && rec.name == L::PRIVATE_DATA_DIR {
                continue;
            }
            latest_by_id
                .entry(rec.file_id)
                .and_modify(|e| {
                    if (*trusted && !e.1) || (*trusted == e.1 && *batch_idx >= e.0) {
                        *e = (*batch_idx, *trusted, rec);
                    }
                })
                .or_insert((*batch_idx, *trusted, rec));
        }

        for (file_id, (batch_idx, trusted, rec)) in latest_by_id {
            let (target_rec, hard_link_target) = if rec.is_hard_link() {
                if let Some(t) = self
                    .journal_private_inodes
                    .get(&rec.special)
                    .or_else(|| self.private_inodes.get(&rec.special))
                {
                    (t, Some(rec.special))
                } else {
                    (rec, Some(rec.special))
                }
            } else {
                (rec, None)
            };

            let is_prev_version = if let Some(live) = live_by_id.get(&file_id) {
                let live_target = if live.is_hard_link() {
                    self.private_inodes.get(&live.special).unwrap_or(live)
                } else {
                    live
                };
                let same_data = live_target.data_fork == target_rec.data_fork;
                let same_rsrc = live_target.resource_fork == target_rec.resource_fork;
                if same_data && same_rsrc {
                    // File is still alive with identical extents (e.g. untouched or renamed).
                    continue;
                }
                true
            } else {
                false
            };

            let parent_path = catalog::folder_path(
                rec.parent_id,
                &self.catalog.folders,
                &self.journal.folder_records,
            )
            .unwrap_or_else(|| format!("/lost+found/dir_{}", rec.parent_id));
            let full_path = catalog::join_path(&parent_path, &rec.name);
            let name = crate::fs_mac::sanitize_component(&rec.name);

            // Data fork plan (when non-empty).
            if !target_rec.data_fork.is_empty() {
                let (extents, complete) = combined_extents.resolve(
                    target_rec.file_id,
                    L::FORK_TYPE_DATA,
                    &target_rec.data_fork,
                );
                if let Some(plan) = self.make_plan(
                    &full_path,
                    &name,
                    file_id,
                    target_rec.data_fork.logical_size,
                    rec.atime_unix(),
                    rec.mtime_unix(),
                    rec.ctime_unix(),
                    rec.crtime_unix(),
                    rec.owner_id,
                    batch_idx,
                    trusted,
                    false,
                    is_prev_version,
                    complete,
                    hard_link_target,
                    &extents,
                ) {
                    self.plans.push(plan);
                }
            }

            // Resource fork plan (when non-empty).
            if !target_rec.resource_fork.is_empty() {
                let (extents, complete) = combined_extents.resolve(
                    target_rec.file_id,
                    L::FORK_TYPE_RESOURCE,
                    &target_rec.resource_fork,
                );
                let rsrc_path = format!("{full_path}.rsrc");
                let rsrc_name = format!("{name}.rsrc");
                if let Some(plan) = self.make_plan(
                    &rsrc_path,
                    &rsrc_name,
                    file_id,
                    target_rec.resource_fork.logical_size,
                    rec.atime_unix(),
                    rec.mtime_unix(),
                    rec.ctime_unix(),
                    rec.crtime_unix(),
                    rec.owner_id,
                    batch_idx,
                    trusted,
                    true,
                    is_prev_version,
                    complete,
                    hard_link_target,
                    &extents,
                ) {
                    self.plans.push(plan);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_plan(
        &self,
        path: &str,
        name: &str,
        file_id: u32,
        size: u64,
        atime: Option<i64>,
        mtime: Option<i64>,
        ctime: Option<i64>,
        crtime: Option<i64>,
        uid: u32,
        batch_index: u32,
        trusted: bool,
        is_resource_fork: bool,
        is_prev_version: bool,
        extents_complete: bool,
        hard_link_target: Option<u32>,
        extents: &[(u32, u32)],
    ) -> Option<Plan> {
        if size > self.header.volume_len {
            return None;
        }
        let mut runs = Vec::new();
        let mut logical = 0u64;
        for &(start, count) in extents {
            if count == 0 {
                continue;
            }
            if start >= self.header.total_blocks
                || u64::from(start).saturating_add(u64::from(count))
                    > u64::from(self.header.total_blocks)
            {
                continue;
            }
            runs.push(Run {
                logical,
                physical: u64::from(start),
                length: u64::from(count),
                unwritten: false,
            });
            logical = logical.saturating_add(u64::from(count));
        }
        let mut flags = Vec::new();
        if !trusted {
            flags.push("JOURNAL_CHECKSUM_BAD".into());
        }
        if !extents_complete || runs.is_empty() {
            flags.push("EXTENT_TREE_INCOMPLETE".into());
        }
        if is_resource_fork {
            flags.push("RESOURCE_FORK".into());
        }
        if hard_link_target.is_some() {
            flags.push("HARD_LINK".into());
        }
        if self.journal.wrapped {
            flags.push("JOURNAL_PARTIAL_RING".into());
        }
        let mut details = vec![format!(
            "HFS{} journal batch #{batch_index} (CNID {file_id}, checksum {})",
            if self.header.kind == crate::fs_mac::MacKind::HfsX {
                "X"
            } else {
                "+"
            },
            if trusted { "ok" } else { "bad" }
        )];
        if is_resource_fork {
            details.push("resource fork recovered from HFS+ catalog record".into());
        }
        if let Some(target_ino) = hard_link_target {
            details.push(format!("hard link targeting private iNode{target_ino}"));
        }
        details.push(
            "HFS+ does not record per-file deletion timestamps in the catalog or journal".into(),
        );
        Some(Plan {
            path: path.to_owned(),
            name: name.to_owned(),
            file_id,
            size,
            atime,
            mtime,
            ctime,
            crtime,
            uid,
            batch_index,
            trusted,
            is_resource_fork,
            is_prev_version,
            extents_complete: extents_complete && !runs.is_empty(),
            hard_link_target,
            runs,
            flags,
            details,
        })
    }

    fn index_live_owners(&mut self) {
        let mut wanted = BTreeSet::new();
        for p in &self.plans {
            for r in &p.runs {
                let end = r.physical.saturating_add(r.length);
                for b in r.physical..end {
                    if let Ok(b32) = u32::try_from(b) {
                        wanted.insert(b32);
                    }
                }
            }
        }
        if wanted.is_empty() {
            return;
        }
        let mut record_extents = |owner: &str, exts: &[(u32, u32)]| {
            for &(start, count) in exts {
                if start >= self.header.total_blocks {
                    continue;
                }
                let end = start.saturating_add(count).min(self.header.total_blocks);
                for b in start..end {
                    if wanted.contains(&b) {
                        self.owners.entry(b).or_insert_with(|| owner.to_owned());
                    }
                }
            }
        };
        for f in &self.catalog.files {
            let parent = catalog::folder_path(f.parent_id, &self.catalog.folders, &BTreeMap::new())
                .unwrap_or_else(|| format!("/dir_{}", f.parent_id));
            let path = catalog::join_path(&parent, &f.name);
            let (dext, _) = self
                .extents
                .resolve(f.file_id, L::FORK_TYPE_DATA, &f.data_fork);
            record_extents(&path, &dext);
            let (rext, _) =
                self.extents
                    .resolve(f.file_id, L::FORK_TYPE_RESOURCE, &f.resource_fork);
            record_extents(&path, &rext);
        }
    }

    /// Build candidate rows matching `only` (all rows when `only` is empty), avoiding reads of
    /// non-matching files.
    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let case_insensitive = !self.catalog.case_sensitive;
        let live_events = self.live_events(only, case_insensitive);
        let plans: Vec<&Plan> = self
            .plans
            .iter()
            .filter(|p| crate::match_path::only_matches(only, &p.path, case_insensitive))
            .collect();
        let total = (live_events.len() + plans.len()) as u64;
        let mut phase = progress.phase("hfs_candidates", "Checking HFS+ files", total)?;
        progress.found(total as usize);
        let mut rows = Vec::with_capacity(total as usize);
        for event in live_events {
            let c = self.stream(media, event, &mut progress.watch(std::io::sink()))?;
            rows.push(c);
            phase.advance()?;
        }
        for p in plans {
            let event = Event {
                attributes: None,
                ino: Some(p.file_id),
                generation: Some(u32::from(p.is_resource_fork)),
                size: p.size,
                atime: p.atime,
                mtime: p.mtime,
                ctime: p.ctime,
                crtime: p.crtime,
                uid: Some(p.uid),
                deleted_at: None,
                deleted_seq: Some(p.batch_index),
                commit_time: None,
                name: p.name.clone(),
                path: p.path.clone(),
                name_evidence: vec![p.path.clone()],
                runs: p.runs.clone(),
                kind: if p.is_prev_version {
                    "PREV_VERSION"
                } else {
                    "DELETED"
                }
                .into(),
                status: "UNVERIFIED".into(),
                trusted: p.trusted && p.extents_complete,
                evidence: Evidence {
                    engine: Engine::Journal,
                    name_status: if p.trusted {
                        NameStatus::Verified
                    } else {
                        NameStatus::Estimated
                    },
                    git_oid: None,
                    name_hypotheses: Vec::new(),
                    duplicate_group: None,
                    orphan_map: None,
                    confidence: if p.trusted && p.extents_complete {
                        "EXACT_EXTENT"
                    } else {
                        "HEURISTIC"
                    }
                    .into(),
                    flags: p.flags.clone(),
                    size_known: true,
                    size_exact: p.extents_complete,
                    variables: Vec::new(),
                    details: p.details.clone(),
                    reused_by: Vec::new(),
                },
            };
            let mut c = self.stream(media, event, &mut progress.watch(std::io::sink()))?;
            self.explain_reuse(&mut c);
            let _ = p.hard_link_target;
            rows.push(c);
            phase.advance()?;
        }
        Ok(rows)
    }

    fn live_events(&self, only: &[String], case_insensitive: bool) -> Vec<Event> {
        let mut out = Vec::new();
        let priv_dir_id = self
            .catalog
            .folders
            .values()
            .find(|f| f.parent_id == L::CNID_ROOT_FOLDER && f.name == L::PRIVATE_DATA_DIR)
            .map(|f| f.folder_id);
        let to_runs = |exts: &[(u32, u32)]| -> Vec<Run> {
            let mut runs = Vec::new();
            let mut logical = 0u64;
            for &(start, count) in exts {
                if count == 0
                    || start >= self.header.total_blocks
                    || u64::from(start).saturating_add(u64::from(count))
                        > u64::from(self.header.total_blocks)
                {
                    continue;
                }
                runs.push(Run {
                    logical,
                    physical: u64::from(start),
                    length: u64::from(count),
                    unwritten: false,
                });
                logical = logical.saturating_add(u64::from(count));
            }
            runs
        };
        let make_live = |path: String,
                         name: String,
                         file_id: u32,
                         is_rsrc: bool,
                         size: u64,
                         atime: Option<i64>,
                         mtime: Option<i64>,
                         ctime: Option<i64>,
                         crtime: Option<i64>,
                         uid: u32,
                         runs: Vec<Run>,
                         complete: bool,
                         missing_target: bool,
                         hard_link: Option<u32>| {
            let mut flags = Vec::new();
            let mut details = vec![format!(
                "live HFS{} catalog entry (CNID {file_id})",
                if self.header.kind == crate::fs_mac::MacKind::HfsX {
                    "X"
                } else {
                    "+"
                }
            )];
            if is_rsrc {
                flags.push("RESOURCE_FORK".into());
                details.push("live resource fork".into());
            }
            if let Some(target_ino) = hard_link {
                flags.push("HARD_LINK".into());
                details.push(format!("hard link targeting private iNode{target_ino}"));
            }
            if missing_target {
                flags.push("HARD_LINK_TARGET_MISSING".into());
            }
            if !complete {
                flags.push("EXTENT_TREE_INCOMPLETE".into());
            }
            let damaged = missing_target || !complete;
            Event {
                attributes: None,
                ino: Some(file_id),
                generation: Some(u32::from(is_rsrc)),
                size,
                atime,
                mtime,
                ctime,
                crtime,
                uid: Some(uid),
                deleted_at: None,
                deleted_seq: None,
                commit_time: None,
                name,
                name_evidence: vec![path.clone()],
                path,
                runs,
                kind: "LIVE".into(),
                status: if damaged { "PARTIAL" } else { "LIVE" }.into(),
                trusted: !damaged,
                evidence: Evidence {
                    engine: Engine::Live,
                    name_status: NameStatus::Verified,
                    git_oid: None,
                    name_hypotheses: Vec::new(),
                    duplicate_group: None,
                    orphan_map: None,
                    confidence: "LIVE".into(),
                    flags,
                    size_known: true,
                    size_exact: complete && !missing_target,
                    variables: Vec::new(),
                    details,
                    reused_by: Vec::new(),
                },
            }
        };
        for f in &self.catalog.files {
            if Some(f.parent_id) == priv_dir_id {
                continue;
            }
            let Some(parent) =
                catalog::folder_path(f.parent_id, &self.catalog.folders, &BTreeMap::new())
            else {
                continue;
            };
            let full_path = catalog::join_path(&parent, &f.name);
            let name = crate::fs_mac::sanitize_component(&f.name);
            let (target, hard_link, missing_target) = if f.is_hard_link() {
                match self.private_inodes.get(&f.special) {
                    Some(t) => (t, Some(f.special), false),
                    None => (f, Some(f.special), true),
                }
            } else {
                (f, None, false)
            };
            if crate::match_path::only_matches(only, &full_path, case_insensitive) {
                let (exts, complete) = if missing_target {
                    (Vec::new(), false)
                } else {
                    self.extents
                        .resolve(target.file_id, L::FORK_TYPE_DATA, &target.data_fork)
                };
                let runs = to_runs(&exts);
                out.push(make_live(
                    full_path.clone(),
                    name.clone(),
                    f.file_id,
                    false,
                    target.data_fork.logical_size,
                    f.atime_unix(),
                    f.mtime_unix(),
                    f.ctime_unix(),
                    f.crtime_unix(),
                    f.owner_id,
                    runs,
                    complete || target.data_fork.logical_size == 0,
                    missing_target,
                    hard_link,
                ));
            }
            if !missing_target && !target.resource_fork.is_empty() {
                let rsrc_path = format!("{full_path}.rsrc");
                if crate::match_path::only_matches(only, &rsrc_path, case_insensitive) {
                    let (rexts, rcomplete) = self.extents.resolve(
                        target.file_id,
                        L::FORK_TYPE_RESOURCE,
                        &target.resource_fork,
                    );
                    let rruns = to_runs(&rexts);
                    out.push(make_live(
                        rsrc_path,
                        format!("{name}.rsrc"),
                        f.file_id,
                        true,
                        target.resource_fork.logical_size,
                        f.atime_unix(),
                        f.mtime_unix(),
                        f.ctime_unix(),
                        f.crtime_unix(),
                        f.owner_id,
                        rruns,
                        rcomplete,
                        false,
                        hard_link,
                    ));
                }
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out
    }

    fn explain_reuse(&self, c: &mut Candidate) {
        if c.damaged_ranges.is_empty() {
            return;
        }
        let mut owners = Vec::new();
        let mut unowned = false;
        for r in &c.event.runs {
            let end = r
                .physical
                .saturating_add(r.length)
                .min(u64::from(self.header.total_blocks));
            for b in r.physical..end {
                let Ok(b32) = u32::try_from(b) else { continue };
                if !self.allocation.is_allocated(b32) {
                    continue;
                }
                match self.owners.get(&b32) {
                    Some(p) if !owners.contains(p) => {
                        if owners.len() < MAX_OWNERS {
                            owners.push(p.clone());
                        }
                    }
                    Some(_) => {}
                    None => unowned = true,
                }
            }
        }
        if !owners.is_empty()
            && !c
                .event
                .evidence
                .flags
                .iter()
                .any(|f| f == "REUSED_BY_LIVE_FILE")
        {
            c.event.evidence.flags.push("REUSED_BY_LIVE_FILE".into());
        }
        if unowned
            && !c
                .event
                .evidence
                .flags
                .iter()
                .any(|f| f == "CLUSTERS_IN_USE")
        {
            c.event.evidence.flags.push("CLUSTERS_IN_USE".into());
        }
        c.event.evidence.reused_by = owners;
    }

    /// Stream one recovered HFS+ fork to `out`, zero-filling allocated (reused) or missing blocks
    /// as half-open damaged intervals.
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let is_live = event.is_live();
        let bs = u64::from(self.header.block_size);
        let total_blocks = event.size.div_ceil(bs);
        if total_blocks > u64::from(self.header.total_blocks) {
            return Err(invalid("HFS+ candidate size exceeds volume size"));
        }
        let mut runs_iter = event.runs.iter().peekable();
        let mut hash = forensics::hashes::MultiHasher::new();
        let mut damage: Vec<[u64; 2]> = Vec::new();
        let mut nonzero = false;
        let mut free_blocks = 0u64;
        let mut mapped_blocks = 0u64;
        let mut position = 0u64;
        let mut buf = Vec::new();

        for l in 0..total_blocks {
            while runs_iter
                .peek()
                .is_some_and(|r| r.logical.saturating_add(r.length) <= l)
            {
                runs_iter.next();
            }
            let take = (event.size - l * bs).min(bs);
            let take_usize =
                usize::try_from(take).map_err(|_| invalid("HFS+ block size overflow"))?;
            mapped_blocks += 1;
            let mapped = runs_iter.peek().filter(|r| r.logical <= l).and_then(|r| {
                let off = l.checked_sub(r.logical)?;
                u32::try_from(r.physical.checked_add(off)?).ok()
            });
            let (read_off, is_damaged) = match mapped {
                Some(pbn) if pbn < self.header.total_blocks => {
                    let allocated = self.allocation.is_allocated(pbn);
                    if is_live {
                        if allocated {
                            (self.header.block_byte_offset(pbn), false)
                        } else {
                            free_blocks += 1;
                            (None, true)
                        }
                    } else if allocated {
                        (None, true)
                    } else {
                        free_blocks += 1;
                        (self.header.block_byte_offset(pbn), false)
                    }
                }
                _ => (None, true),
            };
            if is_damaged {
                match damage.last_mut() {
                    Some(last) if last[1] == position => last[1] = position + take,
                    _ => damage.push([position, position + take]),
                }
            }
            match read_off {
                Some(off) => {
                    buf.resize(take_usize, 0);
                    media.read(off, &mut buf)?;
                    nonzero |= buf.iter().any(|&b| b != 0);
                    hash.update(&buf);
                    out.write_all(&buf)?;
                }
                None => {
                    let zeros = vec![0u8; take_usize];
                    hash.update(&zeros);
                    out.write_all(&zeros)?;
                }
            }
            position += take;
        }
        let incomplete = event.evidence.flags.iter().any(|f| {
            f == "EXTENT_TREE_INCOMPLETE"
                || f == "JOURNAL_CHECKSUM_BAD"
                || f == "HARD_LINK_TARGET_MISSING"
        });
        event.status = if is_live {
            if !damage.is_empty() || media.impaired() || incomplete {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if !damage.is_empty() {
            "PARTIAL"
        } else if media.impaired() || !event.trusted || incomplete {
            "UNVERIFIED"
        } else if !nonzero && event.size > 0 {
            "TRIMMED_SUSPECT"
        } else {
            "VERIFIED"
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

    /// List live files and folders (resolving hard links and reporting resource forks).
    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::new();
        let priv_dir_id = self
            .catalog
            .folders
            .values()
            .find(|f| f.parent_id == L::CNID_ROOT_FOLDER && f.name == L::PRIVATE_DATA_DIR)
            .map(|f| f.folder_id);
        for folder in self.catalog.folders.values() {
            if folder.folder_id == L::CNID_ROOT_FOLDER
                || Some(folder.folder_id) == priv_dir_id
                || folder.name == L::PRIVATE_DIR_DATA
            {
                continue;
            }
            if let Some(path) =
                catalog::folder_path(folder.folder_id, &self.catalog.folders, &BTreeMap::new())
            {
                out.push(LiveEntry {
                    path,
                    kind: "directory",
                    size: 0,
                    sha256: None,
                    hard_link_inode: None,
                    resource_fork_bytes: None,
                    problem: None,
                });
            }
        }
        for f in &self.catalog.files {
            if Some(f.parent_id) == priv_dir_id {
                continue;
            }
            let Some(parent) =
                catalog::folder_path(f.parent_id, &self.catalog.folders, &BTreeMap::new())
            else {
                continue;
            };
            let path = catalog::join_path(&parent, &f.name);
            let (target, hard_link_inode) = if f.is_hard_link() {
                match self.private_inodes.get(&f.special) {
                    Some(t) => (t, Some(f.special)),
                    None => {
                        out.push(LiveEntry {
                            path,
                            kind: "file",
                            size: 0,
                            sha256: None,
                            hard_link_inode: Some(f.special),
                            resource_fork_bytes: None,
                            problem: Some("HARD_LINK_TARGET_MISSING".into()),
                        });
                        continue;
                    }
                }
            } else {
                (f, None)
            };
            let (extents, complete) =
                self.extents
                    .resolve(target.file_id, L::FORK_TYPE_DATA, &target.data_fork);
            let (sha256, problem) = if !complete {
                (None, Some("EXTENT_TREE_INCOMPLETE".into()))
            } else {
                match self.hash_fork(media, &extents, target.data_fork.logical_size) {
                    Ok(h) => (Some(h), None),
                    Err(e) => (None, Some(e.to_string())),
                }
            };
            let rsrc_bytes =
                (!target.resource_fork.is_empty()).then_some(target.resource_fork.logical_size);
            out.push(LiveEntry {
                path,
                kind: "file",
                size: target.data_fork.logical_size,
                sha256,
                hard_link_inode,
                resource_fork_bytes: rsrc_bytes,
                problem,
            });
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn hash_fork(
        &self,
        media: &mut impl Media,
        extents: &[(u32, u32)],
        logical_size: u64,
    ) -> Result<String> {
        let mut hash = Sha256::new();
        let mut left = logical_size;
        let bs = u64::from(self.header.block_size);
        for &(start, count) in extents {
            if left == 0 || start >= self.header.total_blocks {
                break;
            }
            let end = start.saturating_add(count).min(self.header.total_blocks);
            for blk in start..end {
                if left == 0 {
                    break;
                }
                let off = self
                    .header
                    .block_byte_offset(blk)
                    .ok_or_else(|| invalid("fork extent out of range"))?;
                let take = left.min(bs);
                let chunk = read_vec(media, off, take, L::MAX_FILE_READ_CHUNK)?;
                hash.update(&chunk);
                left -= take;
            }
        }
        if left > 0 {
            return Err(invalid("fork ended before logical size"));
        }
        Ok(format!("{:x}", hash.finalize()))
    }

    /// JSON metadata summary for `inspect`.
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "filesystem": self.header.kind.name(),
            "case_sensitive": self.catalog.case_sensitive,
            "geometry": self.header,
            "superblock_source": self.header.header_source,
            "journal": self.journal.present,
            "journal_wrapped": self.journal.wrapped,
            "journal_batches": self.journal.batches.len(),
            "live_folders": self.catalog.folders.len(),
            "live_files": self.catalog.files.len(),
            "deleted_candidates": self.plans.len(),
        })
    }
}
