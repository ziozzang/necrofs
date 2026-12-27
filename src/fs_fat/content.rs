//! A FAT or exFAT volume opened for recovery: its tables, the live files that claim
//! clusters, a plan for every deleted file, and the stream that writes one file.
use super::{
    Kind, Media,
    boot::{self, Geometry},
    exfat,
    table::{Bitmap, Bits, Stop, Table},
    walk::{self, Node},
};
use crate::{
    error::Result,
    forensics,
    fs_ext::{
        NameStatus, Run,
        history::{Engine, Event, Evidence},
        recovery::Candidate,
    },
    progress::Progress,
};
use std::{collections::HashMap, io::Write};

/// Bytes read at once while streaming a file.
const READ: u64 = 4 << 20;
/// Live file names listed for one deleted file whose clusters they now use.
const MAX_OWNERS: usize = 8;
/// Largest up-case table read (the specification's table is about 5.8 KiB compressed).
const MAX_UPCASE: u64 = 256 << 10;

/// Map provenance of a FAT or exFAT candidate (D97).
pub(crate) const RECORDED_RUN: &str = "RECORDED_RUN";
pub(crate) const HEURISTIC: &str = "HEURISTIC";

pub(crate) struct Plan {
    pub node: Node,
    pub runs: Vec<Run>,
    pub confidence: &'static str,
    pub flags: Vec<String>,
}

pub(crate) struct Volume {
    pub geometry: Geometry,
    pub table: Table,
    pub bitmap: Option<Bitmap>,
    claimed: Bits,
    pub warnings: Vec<String>,
    pub live: Vec<Node>,
    pub plans: Vec<Plan>,
    owners: HashMap<u32, u32>,
    owner_paths: Vec<String>,
    /// Folders read during the walk.
    pub directories: usize,
    /// A walk bound was reached, so files may be missing from the list.
    pub limited: bool,
}

fn read_stream(
    media: &mut impl Media,
    g: &Geometry,
    table: &Table,
    s: exfat::Stream,
    cap: u64,
) -> Result<Option<Vec<u8>>> {
    if s.length == 0 || s.length > cap || !g.valid(s.first_cluster) {
        return Ok(None);
    }
    let cluster = u64::from(g.cluster_bytes);
    let needed = s.length.div_ceil(cluster);
    let chain = table.chain(g, s.first_cluster, needed);
    // A broken chain falls back to consecutive clusters, as these streams are normally
    // written in one piece.
    let runs = if chain.stop == Stop::End && chain.clusters == needed {
        chain.runs
    } else {
        vec![(s.first_cluster, u32::try_from(needed).unwrap_or(0))]
    };
    let (mut bytes, _, truncated) =
        walk::read_clusters(media, g, &runs, needed.saturating_mul(cluster))?;
    if truncated || (bytes.len() as u64) < s.length {
        return Ok(None);
    }
    bytes.truncate(s.length as usize);
    Ok(Some(bytes))
}

impl Volume {
    /// Read the boot sector, the FAT, the exFAT bitmap and up-case table, and walk every
    /// folder. Fails only when no boot sector or FAT copy is usable, or the source fails.
    pub(crate) fn open(media: &mut impl Media, progress: &Progress) -> Result<Self> {
        let mut warnings = Vec::new();
        let g = boot::open(media, &mut warnings)?;
        let table = Table::read(media, &g)?;
        if table.differing > 0 {
            warnings.push(format!(
                "FAT_COPIES_DIFFER {} entries differ between the FAT copies. Where one copy names no valid cluster the other was used, and a used entry was preferred to a free one. Files whose chain passes such an entry are flagged FAT_COPIES_DISAGREE.",
                table.differing
            ));
        }
        if table.unreadable_copies > 0 {
            warnings.push(format!(
                "FAT_COPY_UNREADABLE {} FAT copies lie outside the selected range and were not compared.",
                table.unreadable_copies
            ));
        }
        let mut geometry = g;
        if table.dirty || geometry.dirty {
            geometry.dirty = true;
            warnings.push("FAT_VOLUME_DIRTY the volume was not unmounted cleanly. Tables may be half-written; deleted files are judged against them as they are.".into());
        }
        if table.hard_error {
            warnings.push(
                "FAT_VOLUME_HARD_ERROR the volume recorded a disk error when it was last used."
                    .into(),
            );
        }
        let g = geometry;
        let (upcase, bitmap) = if g.kind == Kind::Exfat {
            exfat_tables(media, &g, &table, &mut warnings)?
        } else {
            (exfat::Upcase::ascii(), None)
        };
        let used = |c: u32| match &bitmap {
            Some(b) => b.used(c),
            None => table.used(c),
        };
        // The number of folders is known only at the end. Each folder gives the screen a
        // chance to stop the work.
        let mut phase = progress.phase("fat_directories", "Reading folders", 1)?;
        let tree = walk::walk(media, &g, &table, &upcase, &used, &mut |_| phase.set(0))?;
        phase.set(1)?;
        warnings.extend(tree.warnings.iter().cloned());
        let mut volume = Self {
            claimed: Bits::new(g.entries()),
            geometry: g,
            table,
            bitmap,
            warnings,
            live: tree.live,
            plans: Vec::new(),
            owners: HashMap::new(),
            owner_paths: Vec::new(),
            directories: tree.directories,
            limited: tree.limited,
        };
        if volume.geometry.label.is_none() {
            volume.geometry.label = tree.label;
        }
        volume.plan(tree.deleted);
        volume.claim(&tree.directory_clusters);
        Ok(volume)
    }

    #[cfg(test)]
    pub(super) fn table_for_tests(&self) -> &Table {
        &self.table
    }

    /// True when a cluster may hold another file's bytes now: the FAT (or exFAT bitmap)
    /// marks it used, or a live file or folder claims it.
    pub(crate) fn used(&self, cluster: u32) -> bool {
        self.claimed.get(cluster as usize)
            || match &self.bitmap {
                Some(b) => b.used(cluster),
                None => self.table.used(cluster),
            }
    }

    /// Clusters a live entry occupies, following the FAT or its recorded run.
    pub(crate) fn live_runs(&self, n: &Node) -> (Vec<(u32, u32)>, Option<Stop>, bool) {
        let g = &self.geometry;
        let cluster = u64::from(g.cluster_bytes);
        let needed = n.size.div_ceil(cluster);
        if n.first_cluster == 0 && n.size == 0 {
            return (Vec::new(), None, false);
        }
        if g.kind == Kind::Exfat && n.no_fat_chain {
            let count = needed
                .min(u64::from(g.clusters) + 2 - u64::from(n.first_cluster.min(g.clusters + 1)));
            if !g.valid(n.first_cluster) {
                return (Vec::new(), Some(Stop::OutOfRange(n.first_cluster)), false);
            }
            return (
                vec![(n.first_cluster, u32::try_from(count).unwrap_or(0))],
                None,
                false,
            );
        }
        let limit = if n.directory {
            u64::from(g.clusters)
        } else {
            needed.max(1)
        };
        let chain = self.table.chain(g, n.first_cluster, limit);
        let stop = match chain.stop {
            Stop::End => None,
            Stop::Limit if n.directory => None,
            s => Some(s),
        };
        (chain.runs, stop, chain.disagree)
    }

    fn claim(&mut self, directory_runs: &[(u32, u32)]) {
        let mut wanted = Bits::new(self.geometry.entries());
        for p in &self.plans {
            for r in p.runs.iter().filter(|r| !r.unwritten) {
                for c in r.physical..r.physical.saturating_add(r.length) {
                    wanted.set(c as usize);
                }
            }
        }
        let mut crossed = 0u64;
        let mut damaged = 0usize;
        let mut lines = Vec::new();
        let mut disagree = 0usize;
        let mut owned: Vec<(String, Vec<(u32, u32)>)> = vec![("/".into(), directory_runs.to_vec())];
        for n in self.live.iter().filter(|n| !n.directory) {
            let (runs, stop, differs) = self.live_runs(n);
            if let Some(stop) = stop {
                damaged += 1;
                if lines.len() < 20 {
                    lines.push(format!(
                        "{} live file {} has a damaged cluster chain; it was followed as far as it goes.",
                        stop.code(),
                        n.path
                    ));
                }
            }
            disagree += usize::from(differs);
            owned.push((n.path.clone(), runs));
        }
        let mut bitmap_disagrees = 0u64;
        for (path, runs) in owned {
            let mut index = None;
            for (first, count) in runs {
                for c in first..first.saturating_add(count) {
                    if self.claimed.set(c as usize) {
                        crossed += 1;
                    }
                    if self.bitmap.as_ref().is_some_and(|b| !b.used(c)) {
                        bitmap_disagrees += 1;
                    }
                    if wanted.get(c as usize) {
                        let i = *index.get_or_insert_with(|| {
                            self.owner_paths.push(path.clone());
                            (self.owner_paths.len() - 1) as u32
                        });
                        self.owners.entry(c).or_insert(i);
                    }
                }
            }
        }
        self.warnings.extend(lines);
        if damaged > 20 {
            self.warnings.push(format!(
                "FAT_LIVE_CHAIN_DAMAGED {} more live files have damaged cluster chains.",
                damaged - 20
            ));
        }
        if disagree > 0 {
            self.warnings.push(format!(
                "FAT_COPIES_DISAGREE the FAT copies differ along the chains of {disagree} live files."
            ));
        }
        if crossed > 0 {
            self.warnings.push(format!(
                "FAT_CROSS_LINKED {crossed} clusters are claimed by more than one live file or folder."
            ));
        }
        if bitmap_disagrees > 0 {
            self.warnings.push(format!(
                "EXFAT_BITMAP_DISAGREES {bitmap_disagrees} clusters of live files are marked free in the allocation bitmap. They are treated as used."
            ));
        }
    }

    fn plan(&mut self, deleted: Vec<Node>) {
        let g = self.geometry.clone();
        let cluster = u64::from(g.cluster_bytes);
        let capacity = u64::from(g.clusters).saturating_mul(cluster);
        let (mut empty, mut nowhere, mut impossible) = (0usize, 0usize, 0usize);
        for node in deleted.into_iter().filter(|n| !n.directory) {
            if node.size == 0 {
                empty += 1;
                continue;
            }
            if !g.valid(node.first_cluster) {
                nowhere += 1;
                continue;
            }
            if node.size > capacity {
                impossible += 1;
                continue;
            }
            let needed = node.size.div_ceil(cluster);
            let mut flags: Vec<String> = Vec::new();
            let (pieces, confidence): (Vec<(u32, u64)>, &'static str) =
                if g.kind == Kind::Exfat && node.no_fat_chain {
                    flags.push("NO_FAT_CHAIN".into());
                    (vec![(node.first_cluster, needed)], RECORDED_RUN)
                } else if needed == 1 {
                    (vec![(node.first_cluster, 1)], RECORDED_RUN)
                } else {
                    let chain = (g.kind == Kind::Exfat)
                        .then(|| self.table.chain(&g, node.first_cluster, needed))
                        .filter(|c| {
                            c.stop == Stop::End
                                && c.clusters == needed
                                && c.runs.iter().all(|&(f, n)| {
                                    (f..f.saturating_add(n)).all(|c| !self.bitmap_used(c))
                                })
                        });
                    match chain {
                        Some(chain) => {
                            flags.push("FAT_CHAIN_UNCONFIRMED".into());
                            if chain.disagree {
                                flags.push("FAT_COPIES_DISAGREE".into());
                            }
                            (
                                chain.runs.iter().map(|&(f, n)| (f, u64::from(n))).collect(),
                                HEURISTIC,
                            )
                        }
                        None => {
                            flags.push("CONTIG_ASSUMED".into());
                            (vec![(node.first_cluster, needed)], HEURISTIC)
                        }
                    }
                };
            if confidence == HEURISTIC {
                flags.insert(0, "LOW_CONFIDENCE".into());
            }
            // Clip at the last cluster of the volume. The rest reads as damaged.
            let last = u64::from(g.clusters) + 1;
            let written = node.valid.div_ceil(cluster);
            let mut runs = Vec::new();
            let mut logical = 0u64;
            let mut clipped = false;
            for (first, count) in pieces {
                let first64 = u64::from(first);
                let fits = (last + 1).saturating_sub(first64).min(count);
                clipped |= fits < count;
                // Split where ValidDataLength ends: later clusters were never written.
                let mut done = 0;
                while done < fits {
                    let at = logical + done;
                    let unwritten = at >= written;
                    let len = if unwritten {
                        fits - done
                    } else {
                        (written - at).min(fits - done)
                    };
                    runs.push(Run {
                        logical: at,
                        physical: first64 + done,
                        length: len,
                        unwritten,
                    });
                    done += len;
                }
                logical += count;
                if clipped {
                    break;
                }
            }
            if clipped {
                flags.push("RUN_PAST_VOLUME_END".into());
            }
            if node.valid < node.size {
                flags.push("VALID_DATA_LENGTH_SHORT".into());
            }
            if node.parent_deleted {
                flags.push("IN_DELETED_FOLDER".into());
            }
            if !node.utc {
                flags.push("TIME_ZONE_UNKNOWN".into());
            }
            self.plans.push(Plan {
                node,
                runs,
                confidence,
                flags,
            });
        }
        if empty + nowhere + impossible > 0 {
            self.warnings.push(format!(
                "FAT_DELETED_WITHOUT_DATA {} deleted entries were not listed: {empty} had a size of zero, {nowhere} named no valid first cluster and {impossible} claimed more bytes than the volume holds.",
                empty + nowhere + impossible
            ));
        }
    }

    fn bitmap_used(&self, c: u32) -> bool {
        match &self.bitmap {
            Some(b) => b.used(c),
            None => self.table.used(c),
        }
    }

    /// Deleted and live files found, each streamed once to compute its status and hash.
    pub(crate) fn candidates(
        &self,
        media: &mut impl Media,
        progress: &Progress,
    ) -> Result<Vec<Candidate>> {
        self.candidates_filtered(media, progress, &[])
    }

    /// Stream and hash only live/deleted files matching `only` (all files when `only` is empty).
    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let mut live_nodes: Vec<&Node> = self
            .live
            .iter()
            .filter(|n| !n.directory && crate::match_path::only_matches(only, &n.path, true))
            .collect();
        live_nodes.sort_by(|a, b| a.path.cmp(&b.path));
        let plans: Vec<&Plan> = self
            .plans
            .iter()
            .filter(|p| crate::match_path::only_matches(only, &p.node.path, true))
            .collect();
        let total = (live_nodes.len() + plans.len()) as u64;
        let mut phase = progress.phase("fat_candidates", "Checking files", total)?;
        progress.found(total as usize);
        let mut rows = Vec::with_capacity(total as usize);
        for node in live_nodes {
            if progress.should_stop() {
                break;
            }
            let event = self.live_event(node);
            let c = self.stream(media, event, &mut progress.watch(std::io::sink()))?;
            progress.emit_candidate(&c);
            rows.push(c);
            phase.advance()?;
            if progress.should_stop() {
                break;
            }
        }
        for plan in plans {
            if progress.should_stop() {
                break;
            }
            let event = self.event(plan);
            let mut c = self.stream(media, event, &mut progress.watch(std::io::sink()))?;
            self.explain_damage(&mut c);
            progress.emit_candidate(&c);
            rows.push(c);
            phase.advance()?;
            if progress.should_stop() {
                break;
            }
        }
        progress.flush_candidates();
        Ok(rows)
    }

    fn live_event(&self, n: &Node) -> Event {
        let g = &self.geometry;
        let name = n.path.rsplit('/').next().unwrap_or_default().to_owned();
        let (piece_runs, stop, disagree) = self.live_runs(n);
        let mut runs = Vec::new();
        let mut logical = 0u64;
        for (first, count) in piece_runs {
            if count == 0 || first < 2 {
                continue;
            }
            runs.push(Run {
                logical,
                physical: u64::from(first),
                length: u64::from(count),
                unwritten: false,
            });
            logical = logical.saturating_add(u64::from(count));
        }
        let mut flags = Vec::new();
        let mut details = vec![format!(
            "live directory entry on {} volume (clusters of {} bytes)",
            g.kind.name(),
            g.cluster_bytes
        )];
        if let Some(stop) = stop {
            flags.push("LIVE_CHAIN_DAMAGED".into());
            details.push(format!("cluster chain issue: {}", stop.code()));
        }
        if disagree {
            flags.push("FAT_COPIES_DISAGREE".into());
        }
        Event {
            attributes: None,
            ino: None,
            generation: None,
            size: n.size,
            atime: n.atime,
            mtime: n.mtime,
            ctime: None,
            crtime: n.crtime,
            uid: None,
            deleted_at: None,
            deleted_seq: None,
            commit_time: None,
            name,
            path: n.path.clone(),
            name_evidence: vec![n.path.clone()],
            runs,
            kind: "LIVE".into(),
            status: if stop.is_some() { "PARTIAL" } else { "LIVE" }.into(),
            trusted: stop.is_none(),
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
                size_exact: true,
                variables: Vec::new(),
                details,
                reused_by: Vec::new(),
            },
        }
    }

    fn event(&self, plan: &Plan) -> Event {
        let n = &plan.node;
        let g = &self.geometry;
        let name = n.path.rsplit('/').next().unwrap_or_default().to_owned();
        let mut details = vec![n.name_note.clone()];
        if let Some(at) = n.at {
            details.push(format!("directory entry at byte {at} of the volume"));
        }
        if !n.own_deleted {
            details.push(
                "the entry itself is still marked in use; the folder that lists it was deleted"
                    .into(),
            );
        }
        details.push(format!(
            "first cluster {}, {} bytes recorded, clusters of {} bytes ({})",
            n.first_cluster,
            n.size,
            g.cluster_bytes,
            g.kind.name()
        ));
        Event {
            attributes: None,
            ino: None,
            generation: None,
            size: n.size,
            atime: n.atime,
            mtime: n.mtime,
            ctime: None,
            crtime: n.crtime,
            uid: None,
            deleted_at: None,
            deleted_seq: None,
            commit_time: None,
            name,
            path: n.path.clone(),
            name_evidence: vec![n.path.clone()],
            runs: plan.runs.clone(),
            kind: "DELETED".into(),
            status: "UNVERIFIED".into(),
            trusted: false,
            evidence: Evidence {
                engine: Engine::Directory,
                name_status: if n.name_whole {
                    NameStatus::Verified
                } else {
                    NameStatus::Estimated
                },
                git_oid: None,
                name_hypotheses: Vec::new(),
                duplicate_group: None,
                orphan_map: None,
                confidence: plan.confidence.into(),
                flags: plan.flags.clone(),
                size_known: true,
                size_exact: true,
                variables: Vec::new(),
                details,
                reused_by: Vec::new(),
            },
        }
    }

    /// Say whose clusters a damaged file now overlaps.
    fn explain_damage(&self, c: &mut Candidate) {
        if c.damaged_ranges.is_empty() {
            return;
        }
        let mut owners: Vec<String> = Vec::new();
        let mut unowned = false;
        for r in c.event.runs.iter().filter(|r| !r.unwritten) {
            for cl in r.physical..r.physical.saturating_add(r.length) {
                let Ok(cl) = u32::try_from(cl) else { continue };
                if !self.used(cl) {
                    continue;
                }
                match self
                    .owners
                    .get(&cl)
                    .and_then(|&i| self.owner_paths.get(i as usize))
                {
                    Some(p) if !owners.contains(p) => {
                        if owners.len() < MAX_OWNERS {
                            owners.push(p.clone())
                        }
                    }
                    Some(_) => {}
                    None => unowned = true,
                }
            }
        }
        let flags = &mut c.event.evidence.flags;
        if !owners.is_empty() {
            flags.push("REUSED_BY_LIVE_FILE".into());
        }
        if unowned {
            flags.push("CLUSTERS_IN_USE".into());
        }
        c.event.evidence.reused_by = owners;
    }

    /// Write one file: free clusters are read, clusters that are used again and clusters
    /// past the volume become zeros and damaged ranges, never-written clusters zeros.
    ///
    /// Never returns VERIFIED: PARTIAL when a range is damaged, TRIMMED_SUSPECT when every
    /// byte is zero, UNVERIFIED otherwise. Fails on a map that does not fit the volume.
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let g = &self.geometry;
        let cluster = u64::from(g.cluster_bytes);
        let total = event.size.div_ceil(cluster);
        if total > u64::from(g.clusters) {
            return Err(super::invalid("candidate is larger than the volume"));
        }
        let mut end = 0u64;
        for r in &event.runs {
            let last = r
                .physical
                .checked_add(r.length)
                .and_then(|n| n.checked_sub(1));
            if r.length == 0
                || r.logical < end
                || r.physical < 2
                || last.is_none_or(|l| l > u64::from(g.clusters) + 1)
            {
                return Err(super::invalid("invalid candidate map"));
            }
            end = r
                .logical
                .checked_add(r.length)
                .filter(|&n| n <= total)
                .ok_or_else(|| super::invalid("candidate map past its size"))?;
        }
        let is_live = event.is_live();
        // Pieces of the output: (bytes, source offset or None for zeros, damaged).
        let mut pieces: Vec<(u64, Option<u64>, bool)> = Vec::new();
        let (mut mapped, mut free) = (0u64, 0u64);
        let mut runs = event.runs.iter().peekable();
        for l in 0..total {
            while runs.peek().is_some_and(|r| r.logical + r.length <= l) {
                runs.next();
            }
            let count = (event.size - l * cluster).min(cluster);
            mapped += 1;
            let piece = match runs.peek().filter(|r| r.logical <= l) {
                Some(r) => {
                    let c = r.physical + (l - r.logical);
                    let c32 = u32::try_from(c).unwrap_or(u32::MAX);
                    if is_live {
                        // A live file's own clusters are legitimately marked used in FAT/bitmap.
                        if r.unwritten {
                            (count, None, false)
                        } else {
                            match g.cluster_offset(c32) {
                                Some(at) => (count, Some(at), false),
                                None => (count, None, true),
                            }
                        }
                    } else if self.used(c32) {
                        (count, None, true)
                    } else {
                        free += 1;
                        if r.unwritten {
                            (count, None, false)
                        } else {
                            (count, g.cluster_offset(c32), false)
                        }
                    }
                }
                None => (count, None, true),
            };
            match pieces.last_mut() {
                Some((len, Some(at), false))
                    if !piece.2
                        && piece.1.is_some_and(|p| Some(p) == at.checked_add(*len))
                        && *len + piece.0 <= READ =>
                {
                    *len += piece.0
                }
                Some((len, None, damaged)) if piece.1.is_none() && piece.2 == *damaged => {
                    *len += piece.0
                }
                _ => pieces.push(piece),
            }
        }
        let mut hash = forensics::hashes::MultiHasher::new();
        let mut damage: Vec<[u64; 2]> = Vec::new();
        let mut nonzero = false;
        let mut position = 0u64;
        let mut buffer = Vec::new();
        for (len, at, damaged) in pieces {
            let size = usize::try_from(len).map_err(|_| super::invalid("piece too large"))?;
            if damaged {
                match damage.last_mut() {
                    Some(last) if last[1] == position => last[1] = position + len,
                    _ => damage.push([position, position + len]),
                }
            }
            match at {
                Some(at) => {
                    buffer.resize(size, 0);
                    if at.checked_add(len).is_none_or(|e| e > media.len()) {
                        return Err(super::invalid("cluster past the end of the source"));
                    }
                    media.read(at, &mut buffer)?;
                    nonzero |= buffer.iter().any(|&b| b != 0);
                    hash.update(&buffer);
                    out.write_all(&buffer)?;
                }
                None => {
                    // Zeros, written in bounded pieces.
                    let zeros = vec![0u8; size.min(READ as usize)];
                    let mut left = size;
                    while left > 0 {
                        let n = left.min(zeros.len());
                        let chunk = zeros.get(..n).unwrap_or_default();
                        hash.update(chunk);
                        out.write_all(chunk)?;
                        left -= n;
                    }
                }
            }
            position += len;
        }
        let chain_damaged = event
            .evidence
            .flags
            .iter()
            .any(|f| f == "LIVE_CHAIN_DAMAGED");
        event.status = if is_live {
            if !damage.is_empty() || media.impaired() || chain_damaged {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if !damage.is_empty() {
            "PARTIAL"
        } else if media.impaired() {
            "UNVERIFIED"
        } else if !nonzero {
            "TRIMMED_SUSPECT"
        } else {
            // No journal records the deletion or the cluster map, so nothing better (D97).
            "UNVERIFIED"
        }
        .into();
        let digests = hash.finalize();
        let mut candidate = Candidate {
            event,
            free_block_ratio: if is_live || mapped == 0 {
                0.0
            } else {
                free as f64 / mapped as f64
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

    /// Facts about the volume for `inspect` and the agent's plan.
    pub(crate) fn report(&self) -> serde_json::Value {
        let g = &self.geometry;
        serde_json::json!({
            "filesystem": g.kind.name(),
            "geometry": g,
            "boot_source": g.boot_source,
            "fat_copies_differing_entries": self.table.differing,
            "allocation_bitmap": if g.kind == Kind::Exfat { Some(self.bitmap.is_some()) } else { None },
            "folders_read": self.directories,
            "live_entries": self.live.len(),
            "deleted_files": self.plans.len(),
            "journal": false,
        })
    }
}

/// Read the exFAT up-case table and allocation bitmap named in the root directory.
pub(crate) fn exfat_tables(
    media: &mut impl Media,
    g: &Geometry,
    table: &Table,
    warnings: &mut Vec<String>,
) -> Result<(exfat::Upcase, Option<Bitmap>)> {
    let cluster = u64::from(g.cluster_bytes);
    let chain = table.chain(g, g.root_cluster, (1u64 << 20).div_ceil(cluster).max(1));
    let (bytes, _, _) = walk::read_clusters(media, g, &chain.runs, 1 << 20)?;
    let root = exfat::parse(&bytes, &|_| None, &exfat::Upcase::ascii());
    let upcase = match root.upcase {
        Some(s) => match read_stream(media, g, table, s, MAX_UPCASE)? {
            Some(raw) if exfat::table_checksum(&raw) == s.checksum => exfat::Upcase::decode(&raw),
            _ => {
                warnings.push("EXFAT_UPCASE_UNREADABLE the up-case table is missing or fails its checksum. Name hashes were checked with the ASCII rule only.".into());
                exfat::Upcase::ascii()
            }
        },
        None => {
            warnings.push("EXFAT_UPCASE_UNREADABLE the root folder names no up-case table. Name hashes were checked with the ASCII rule only.".into());
            exfat::Upcase::ascii()
        }
    };
    let index = usize::from(g.active_fat).min(root.bitmaps.len().saturating_sub(1));
    let need = Bitmap::bytes_for(g.clusters);
    let bitmap = match root.bitmaps.get(index).copied() {
        Some(s) if s.length >= need => {
            read_stream(media, g, table, s, need.max(s.length).min(64 << 20))?.map(Bitmap::new)
        }
        _ => None,
    };
    if bitmap.is_none() {
        warnings.push("EXFAT_BITMAP_UNREADABLE the allocation bitmap is missing or unreadable. Clusters were judged by the FAT and by the live files that claim them, which can show reused clusters as free.".into());
    }
    Ok((upcase, bitmap))
}
