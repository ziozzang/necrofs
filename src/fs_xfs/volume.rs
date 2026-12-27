//! Unified read-only XFS volume reader: superblock, AG headers, live tree, circular journal
//! recovery (`Engine::Journal`), unlinked-inode recovery (`Engine::Orphan`), targeted `--only`
//! filtering, and deterministic streaming with multi-hash, entropy, and MIME enrichment.

use super::{
    Media, Superblock,
    ag::{self, Agf, Agi},
    dir,
    inode::{Extent, Inode, Xattr, extent_in_bounds},
    journal::{self, JournalData, LogRecordInfo},
    layout as L, sanitize_component,
};
use crate::{
    error::{Error, Result},
    forensics::{self, hashes::MultiHasher},
    fs_ext::{
        NameStatus,
        attributes::{Attributes, Stamp},
        history::{Engine, Event, Evidence},
        mapping::Run,
        recovery::Candidate,
    },
    match_path,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Write,
};

/// One live filesystem object discovered by walking from `sb_rootino`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveNode {
    pub path: String,
    pub ino: u64,
    pub kind: &'static str,
    pub size: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub generation: u32,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub crtime: Option<i64>,
    pub crc_ok: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub xattrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    #[serde(skip)]
    pub extents: Vec<Extent>,
}

/// Internal plan describing one recoverable file (live, journal-deleted, or unlinked orphan).
#[derive(Clone)]
struct FilePlan {
    event: Event,
    extents: Vec<Extent>,
    inline_data: Option<Vec<u8>>,
    committed_journal: bool,
    journal_crc_ok: bool,
}

/// Opened read-only XFS volume.
pub(crate) struct Volume {
    pub sb: Superblock,
    pub agfs: Vec<Agf>,
    pub agis: Vec<Agi>,
    pub live: Vec<LiveNode>,
    pub journal: JournalData,
    pub log_records: Vec<LogRecordInfo>,
    pub warnings: Vec<String>,
    live_inos: BTreeSet<u64>,
    live_blocks: BTreeSet<u64>,
    plans: Vec<FilePlan>,
}

impl Volume {
    /// Open an XFS volume read-only, walk the live directory tree, scan the circular journal,
    /// and discover unlinked inodes with intact extents.
    pub(crate) fn open(media: &mut impl Media) -> Result<Self> {
        let mut warnings = Vec::new();
        let sb = Superblock::read_primary_or_backup(media, &mut warnings)?;
        let mut agfs = Vec::with_capacity(sb.agcount.min(64) as usize);
        let mut agis = Vec::with_capacity(sb.agcount.min(64) as usize);
        for agno in 0..sb.agcount {
            match Agf::read(media, &sb, agno) {
                Ok(agf) => {
                    if agf.crc_ok == Some(false) {
                        warnings.push(format!("XFS_AGF_CHECKSUM_BAD AG {agno} AGF failed CRC32C."));
                    }
                    agfs.push(agf);
                }
                Err(e) => warnings.push(format!("XFS_AGF_UNREADABLE AG {agno}: {e}")),
            }
            match Agi::read(media, &sb, agno) {
                Ok(agi) => {
                    if agi.crc_ok == Some(false) {
                        warnings.push(format!("XFS_AGI_CHECKSUM_BAD AG {agno} AGI failed CRC32C."));
                    }
                    agis.push(agi);
                }
                Err(e) => warnings.push(format!("XFS_AGI_UNREADABLE AG {agno}: {e}")),
            }
        }

        let live_tree = walk_live_tree(media, &sb, &mut warnings);
        let (live, live_inos, live_blocks, mut live_plans, live_dirs) = (
            live_tree.nodes,
            live_tree.inos,
            live_tree.blocks,
            live_tree.plans,
            live_tree.dirs,
        );
        let (journal, log_records) = journal::scan_log(media, &sb);
        warnings.extend(journal.warnings.iter().cloned());

        let journal_plans =
            collect_journal_deleted(media, &sb, &journal, &live_inos, &live_dirs, &mut warnings);
        let mut covered_inos = live_inos.clone();
        for jp in &journal_plans {
            if let Some(ino) = jp.event.ino {
                covered_inos.insert(u64::from(ino));
            }
        }
        let orphan_plans = collect_unlinked_inodes(
            media,
            &sb,
            &agis,
            &journal,
            &live_dirs,
            &covered_inos,
            &mut warnings,
        );

        live_plans.extend(journal_plans);
        live_plans.extend(orphan_plans);
        if media.impaired() {
            warnings.push(
                "BAD_RANGES some sectors could not be read and were replaced by zeros.".into(),
            );
        }

        Ok(Self {
            sb,
            agfs,
            agis,
            live,
            journal,
            log_records,
            warnings,
            live_inos,
            live_blocks,
            plans: live_plans,
        })
    }

    /// Build a JSON metadata report for `necrofs inspect`.
    pub(crate) fn report(&self) -> Value {
        json!({
            "filesystem": "xfs",
            "xfs_version": self.sb.version,
            "label": self.sb.label,
            "uuid": self.sb.uuid_text,
            "block_size": self.sb.blocksize,
            "sector_size": self.sb.sectsize,
            "inode_size": self.sb.inodesize,
            "data_blocks": self.sb.dblocks,
            "ag_blocks": self.sb.agblocks,
            "ag_count": self.sb.agcount,
            "agf_count": self.agfs.len(),
            "agi_count": self.agis.len(),
            "root_inode": self.sb.rootino,
            "log_start": self.sb.logstart,
            "log_blocks": self.sb.logblocks,
            "superblock_source": self.sb.superblock_source,
            "sb_crc_ok": self.sb.crc_ok,
            "has_ftype": self.sb.has_ftype(),
            "has_bigtime": self.sb.has_bigtime(),
            "live_entries": self.live.len(),
            "journal": self.journal.summary,
            "deleted_candidates": self.plans.iter().filter(|p| !p.event.is_live()).count(),
            "live_inos_count": self.live_inos.len(),
        })
    }

    /// Compute SHA-256 of one live regular file (for `inspect --live-tree`).
    pub(crate) fn live_sha256(&self, media: &mut impl Media, node: &LiveNode) -> Option<String> {
        if node.kind != "file" {
            return None;
        }
        let max_size = media.len().saturating_mul(2).max(16 << 20);
        if node.size > max_size {
            return None;
        }
        let mut hasher = MultiHasher::new();
        let bs = u64::from(self.sb.blocksize);
        let zeros = vec![0u8; bs as usize];
        let mut buf = vec![0u8; bs as usize];
        let mut remaining = node.size;
        let mut logical = 0u64;
        for ext in &node.extents {
            while logical < ext.startoff && remaining > 0 {
                let take = remaining.min(bs) as usize;
                hasher.update(&zeros[..take]);
                remaining -= take as u64;
                logical = logical.saturating_add(1);
            }
            for i in 0..ext.blockcount {
                if remaining == 0 {
                    break;
                }
                let take = remaining.min(bs) as usize;
                if ext.unwritten {
                    hasher.update(&zeros[..take]);
                } else {
                    let fsbno = ext.startblock.checked_add(i)?;
                    let off = self.sb.fsblock_to_byte(fsbno)?;
                    media.read(off, &mut buf[..take]).ok()?;
                    hasher.update(&buf[..take]);
                }
                remaining -= take as u64;
                logical = logical.saturating_add(1);
            }
        }
        while remaining > 0 {
            let take = remaining.min(bs) as usize;
            hasher.update(&zeros[..take]);
            remaining -= take as u64;
        }
        Some(hasher.finalize().sha256)
    }

    /// Return all unified `LIVE` + `DELETED` candidates enriched with multi-hash, entropy, and MIME.
    pub(crate) fn candidates(&self, media: &mut impl Media) -> Result<Vec<Candidate>> {
        self.candidates_filtered(media, &[])
    }

    /// Return unified candidates matching `only` globs/paths, avoiding data reads for non-matches.
    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let mut out = Vec::new();
        for plan in &self.plans {
            if !match_path::only_matches(only, &plan.event.path, false) {
                continue;
            }
            let cand = self.stream_plan(media, plan, &mut std::io::sink())?;
            out.push(cand);
        }
        Ok(out)
    }

    /// Stream one candidate's bytes to `out` and return the matching [`Candidate`].
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let matched = self.plans.iter().find(|p| {
            p.event.ino == event.ino
                && p.event.generation == event.generation
                && p.event.path == event.path
                && p.event.size == event.size
                && p.event.evidence.engine == event.evidence.engine
        });
        if let Some(plan) = matched {
            return self.stream_plan(media, plan, out);
        }
        // Fallback: reconstruct directly from `event.runs` (linear physical blocks).
        self.stream_from_runs(media, event, out)
    }

    fn stream_plan(
        &self,
        media: &mut impl Media,
        plan: &FilePlan,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        if let Some(inline) = &plan.inline_data {
            let take = usize::try_from(plan.event.size)
                .unwrap_or(inline.len())
                .min(inline.len());
            let payload = &inline[..take];
            out.write_all(payload)?;
            let mut hasher = MultiHasher::new();
            hasher.update(payload);
            let digests = hasher.finalize();
            let mut ev = plan.event.clone();
            if ev.is_live() {
                ev.status = "LIVE".into();
            } else if ev.size > 0 && payload.iter().all(|&b| b == 0) {
                ev.status = "TRIMMED_SUSPECT".into();
                ev.evidence.confidence = "TRIMMED_SUSPECT".into();
            }
            let mut cand = Candidate {
                event: ev,
                free_block_ratio: if plan.event.is_live() { 0.0 } else { 1.0 },
                damaged_ranges: Vec::new(),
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
        self.stream_extents(
            media,
            plan.event.clone(),
            &plan.extents,
            plan.committed_journal,
            plan.journal_crc_ok,
            out,
        )
    }

    fn stream_extents(
        &self,
        media: &mut impl Media,
        mut event: Event,
        extents: &[Extent],
        committed_journal: bool,
        journal_crc_ok: bool,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let bs = u64::from(self.sb.blocksize);
        let is_live = event.is_live();
        let mut hasher = MultiHasher::new();
        let mut damaged = Vec::<[u64; 2]>::new();
        let mut total_blocks = 0u64;
        let mut free_blocks = 0u64;
        let mut any_nonzero = false;
        let mut read_error = false;
        let zeros = vec![0u8; bs as usize];
        let max_size = media.len().saturating_mul(2).max(16 << 20);
        let effective_size = event.size.min(max_size);
        if event.size > max_size {
            damaged.push([max_size, event.size]);
            read_error = true;
            event.evidence.flags.push("IMPLAUSIBLE_FILE_SIZE".into());
            event.evidence.details.push(format!(
                "Claimed file size ({} bytes) exceeds plausible sparse bound ({max_size} bytes)",
                event.size
            ));
        }

        let mut ext_idx = 0usize;
        let n_logical = effective_size.div_ceil(bs);
        let mut logical = 0u64;
        while logical < n_logical {
            while ext_idx < extents.len()
                && extents[ext_idx]
                    .startoff
                    .saturating_add(extents[ext_idx].blockcount)
                    <= logical
            {
                ext_idx += 1;
            }
            let Some(ext) = extents.get(ext_idx) else {
                // Trailing sparse hole: stream in block-sized zero chunks.
                let mut left = effective_size.saturating_sub(logical.saturating_mul(bs));
                while left > 0 {
                    let take = left.min(bs) as usize;
                    out.write_all(&zeros[..take])?;
                    hasher.update(&zeros[..take]);
                    left -= take as u64;
                }
                break;
            };
            if ext.startoff > logical {
                let gap_end = ext.startoff.min(n_logical);
                let byte_start = logical.saturating_mul(bs);
                let byte_end = gap_end.saturating_mul(bs).min(effective_size);
                let mut left = byte_end.saturating_sub(byte_start);
                while left > 0 {
                    let take = left.min(bs) as usize;
                    out.write_all(&zeros[..take])?;
                    hasher.update(&zeros[..take]);
                    left -= take as u64;
                }
                logical = gap_end;
                continue;
            }
            let byte_off = logical.saturating_mul(bs);
            let count = effective_size.saturating_sub(byte_off).min(bs) as usize;
            let active = (ext.startoff <= logical
                && logical < ext.startoff.saturating_add(ext.blockcount))
            .then_some(ext);
            let cur_logical = logical;
            logical += 1;
            if let Some(ext) = active {
                total_blocks += 1;
                if ext.unwritten {
                    if !is_live {
                        free_blocks += 1;
                    }
                    out.write_all(&zeros[..count])?;
                    hasher.update(&zeros[..count]);
                    continue;
                }
                let rel = cur_logical - ext.startoff;
                let Some(fsbno) = ext.startblock.checked_add(rel) else {
                    mark_damage(&mut damaged, byte_off, count);
                    read_error = true;
                    out.write_all(&zeros[..count])?;
                    hasher.update(&zeros[..count]);
                    continue;
                };
                let Some((agno, agbno)) = self.sb.split_fsblock(fsbno) else {
                    mark_damage(&mut damaged, byte_off, count);
                    read_error = true;
                    out.write_all(&zeros[..count])?;
                    hasher.update(&zeros[..count]);
                    continue;
                };
                let Some(lin_blk) = self.sb.agbno_to_daddr_block(agno, agbno) else {
                    mark_damage(&mut damaged, byte_off, count);
                    read_error = true;
                    out.write_all(&zeros[..count])?;
                    hasher.update(&zeros[..count]);
                    continue;
                };
                if !is_live && self.live_blocks.contains(&lin_blk) {
                    mark_damage(&mut damaged, byte_off, count);
                } else if !is_live {
                    free_blocks += 1;
                }
                let Some(phys_off) = self.sb.lin_block_to_byte(lin_blk) else {
                    mark_damage(&mut damaged, byte_off, count);
                    read_error = true;
                    out.write_all(&zeros[..count])?;
                    hasher.update(&zeros[..count]);
                    continue;
                };
                let mut buf = vec![0u8; count];
                let bad_before = media.impaired();
                if media.read(phys_off, &mut buf).is_err() || (!bad_before && media.impaired()) {
                    mark_damage(&mut damaged, byte_off, count);
                    read_error = true;
                    out.write_all(&zeros[..count])?;
                    hasher.update(&zeros[..count]);
                } else {
                    if buf.iter().any(|&b| b != 0) {
                        any_nonzero = true;
                    }
                    out.write_all(&buf)?;
                    hasher.update(&buf);
                }
            } else {
                // Sparse hole within file size.
                out.write_all(&zeros[..count])?;
                hasher.update(&zeros[..count]);
            }
        }

        let digests = hasher.finalize();
        if is_live {
            event.status = if read_error || !damaged.is_empty() {
                "PARTIAL".into()
            } else {
                "LIVE".into()
            };
        } else if !damaged.is_empty() || read_error {
            event.status = "PARTIAL".into();
            event.evidence.confidence = "PARTIAL".into();
            event.trusted = false;
        } else if event.size > 0 && !any_nonzero {
            event.status = "TRIMMED_SUSPECT".into();
            event.evidence.confidence = "TRIMMED_SUSPECT".into();
            event.trusted = false;
        } else if event.evidence.engine == Engine::Journal {
            if committed_journal && journal_crc_ok {
                event.status = "VERIFIED".into();
                event.evidence.confidence = "VERIFIED".into();
                event.trusted = true;
            } else {
                event.status = "UNVERIFIED".into();
                event.evidence.confidence = "UNVERIFIED".into();
                event.trusted = false;
            }
        } else {
            event.status = "UNVERIFIED".into();
            event.evidence.confidence = "MAPPED_ORPHAN".into();
            event.trusted = false;
        }

        let ratio = if total_blocks == 0 {
            if is_live { 0.0 } else { 1.0 }
        } else {
            free_blocks as f64 / total_blocks as f64
        };
        let mut cand = Candidate {
            event,
            free_block_ratio: ratio,
            damaged_ranges: damaged,
            content_sha256: digests.sha256.clone(),
            content_sha1: None,
            content_md5: None,
            entropy: None,
            mime: None,
            yara_matches: Vec::new(),
        };
        forensics::enrich_candidate(&mut cand, digests);
        Ok(cand)
    }

    fn stream_from_runs(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let mut extents = Vec::with_capacity(event.runs.len());
        for r in &event.runs {
            let agno = u32::try_from(r.physical / u64::from(self.sb.agblocks))
                .map_err(|_| Error::Invalid("run AG overflow".into()))?;
            let agbno = u32::try_from(r.physical % u64::from(self.sb.agblocks))
                .map_err(|_| Error::Invalid("run agbno overflow".into()))?;
            let fsbno = (u64::from(agno) << u32::from(self.sb.agblklog)) | u64::from(agbno);
            extents.push(Extent {
                startoff: r.logical,
                startblock: fsbno,
                blockcount: r.length,
                unwritten: r.unwritten,
            });
        }
        let is_journal = event.evidence.engine == Engine::Journal;
        let trusted = event.trusted;
        self.stream_extents(media, event, &extents, is_journal, trusted, out)
    }
}

fn mark_damage(ranges: &mut Vec<[u64; 2]>, offset: u64, count: usize) {
    let end = offset.saturating_add(count as u64);
    if let Some(last) = ranges.last_mut()
        && last[1] == offset
    {
        last[1] = end;
        return;
    }
    ranges.push([offset, end]);
}

fn make_attrs(inode: &Inode) -> Attributes {
    let stamp = |secs: Option<i64>| Stamp {
        seconds_low: secs.unwrap_or(0) as i32 as u32,
        extra: 0,
    };
    Attributes {
        mode: inode.mode,
        uid: inode.uid,
        gid: inode.gid,
        atime: stamp(inode.atime),
        mtime: stamp(inode.mtime),
        ctime: stamp(inode.ctime),
        crtime: inode.crtime.map(|s| stamp(Some(s))),
    }
}

fn extents_to_runs(sb: &Superblock, extents: &[Extent]) -> Vec<Run> {
    let mut runs = Vec::with_capacity(extents.len());
    for ext in extents {
        if let Some((agno, agbno)) = sb.split_fsblock(ext.startblock)
            && let Some(phys) = sb.agbno_to_daddr_block(agno, agbno)
        {
            runs.push(Run {
                logical: ext.startoff,
                physical: phys,
                length: ext.blockcount,
                unwritten: ext.unwritten,
            });
        }
    }
    runs
}

struct LiveTree {
    nodes: Vec<LiveNode>,
    inos: BTreeSet<u64>,
    blocks: BTreeSet<u64>,
    plans: Vec<FilePlan>,
    dirs: BTreeMap<u64, String>,
}

fn walk_live_tree(media: &mut impl Media, sb: &Superblock, warnings: &mut Vec<String>) -> LiveTree {
    let mut nodes = Vec::new();
    let mut live_inos = BTreeSet::new();
    let mut live_blocks = BTreeSet::new();
    let mut plans: Vec<FilePlan> = Vec::new();
    let mut live_plan_by_ino: BTreeMap<u64, usize> = BTreeMap::new();
    let mut live_dirs = BTreeMap::new();
    let mut visited_dirs = BTreeSet::new();
    let mut queue = VecDeque::new();

    if sb.rootino == 0 {
        warnings.push("XFS_INVALID_ROOTINO root inode number is 0.".into());
        return LiveTree {
            nodes,
            inos: live_inos,
            blocks: live_blocks,
            plans,
            dirs: live_dirs,
        };
    }
    queue.push_back((sb.rootino, "/".to_owned()));
    live_dirs.insert(sb.rootino, "/".to_owned());

    while let Some((dir_ino, dir_path)) = queue.pop_front() {
        if !visited_dirs.insert(dir_ino) || nodes.len() >= L::MAX_DIR_ENTRIES {
            continue;
        }
        let dir_inode = match Inode::read(media, sb, dir_ino) {
            Ok(i) => i,
            Err(e) => {
                warnings.push(format!("XFS_DIR_UNREADABLE inode {dir_ino}: {e}"));
                continue;
            }
        };
        if dir_inode.crc_ok == Some(false) {
            warnings.push(format!(
                "XFS_INODE_CHECKSUM_BAD dir inode {dir_ino} failed CRC32C."
            ));
        }
        live_inos.insert(dir_ino);
        if let Ok((dexts, _)) = dir_inode.data_extents(media, sb) {
            for ext in dexts {
                mark_live_blocks(sb, ext, &mut live_blocks);
            }
        }
        let (entries, dir_issues) = dir::read_dir(media, sb, &dir_inode);
        warnings.extend(dir_issues);

        for entry in entries {
            if nodes.len() >= L::MAX_DIR_ENTRIES {
                break;
            }
            let safe_name = sanitize_component(&entry.name);
            let full_path = if dir_path == "/" {
                format!("/{safe_name}")
            } else {
                format!("{dir_path}/{safe_name}")
            };
            let child = match Inode::read(media, sb, entry.ino) {
                Ok(i) => i,
                Err(e) => {
                    warnings.push(format!(
                        "XFS_INODE_UNREADABLE {full_path} (inode {}): {e}",
                        entry.ino
                    ));
                    continue;
                }
            };
            if child.crc_ok == Some(false) {
                warnings.push(format!(
                    "XFS_INODE_CHECKSUM_BAD inode {} ({full_path}) failed CRC32C.",
                    entry.ino
                ));
            }
            if child.mode == 0 || child.nlink == 0 {
                warnings.push(format!(
                    "XFS_DANGLING_DIRENT {full_path} points to unlinked inode {}",
                    entry.ino
                ));
                continue;
            }
            live_inos.insert(entry.ino);
            let (xattrs, xa_issues) = child.xattrs(media, sb);
            warnings.extend(xa_issues);
            let xattr_names: Vec<String> = xattrs.iter().map(Xattr::full_name).collect();

            let (kind, extents, inline_data, symlink_target) = if child.is_dir() {
                live_dirs
                    .entry(entry.ino)
                    .or_insert_with(|| full_path.clone());
                queue.push_back((entry.ino, full_path.clone()));
                ("directory", Vec::new(), None, None)
            } else if child.is_file() {
                match child.format {
                    L::DINODE_FMT_LOCAL => {
                        let data = child.local_data().ok().map(<[u8]>::to_vec);
                        ("file", Vec::new(), data, None)
                    }
                    _ => {
                        let (exts, ei) = child.data_extents(media, sb).unwrap_or_default();
                        warnings.extend(ei);
                        for &ext in &exts {
                            mark_live_blocks(sb, ext, &mut live_blocks);
                        }
                        ("file", exts, None, None)
                    }
                }
            } else if child.is_symlink() {
                let target = if child.format == L::DINODE_FMT_LOCAL {
                    child
                        .local_data()
                        .ok()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                } else {
                    None
                };
                ("symlink", Vec::new(), None, target)
            } else {
                ("special", Vec::new(), None, None)
            };

            let node = LiveNode {
                path: full_path.clone(),
                ino: entry.ino,
                kind,
                size: child.size,
                mode: child.mode,
                uid: child.uid,
                gid: child.gid,
                nlink: child.nlink,
                generation: child.generation,
                atime: child.atime,
                mtime: child.mtime,
                ctime: child.ctime,
                crtime: child.crtime,
                crc_ok: child.crc_ok,
                xattrs: xattr_names,
                symlink_target,
                extents: extents.clone(),
            };
            if kind == "file" {
                if let Some(&idx) = live_plan_by_ino.get(&entry.ino) {
                    if let Some(existing) = plans.get_mut(idx)
                        && !existing.event.name_evidence.contains(&full_path)
                    {
                        existing.event.name_evidence.push(full_path.clone());
                        existing
                            .event
                            .evidence
                            .details
                            .push(format!("hard-link alias: {full_path}"));
                    }
                } else {
                    let runs = extents_to_runs(sb, &extents);
                    let mut details = Vec::new();
                    if child.nlink > 1 {
                        details.push(format!("hard link (nlink={})", child.nlink));
                    }
                    if !node.xattrs.is_empty() {
                        details.push(format!("xattrs: {}", node.xattrs.join(", ")));
                    }
                    let ev = Event {
                        attributes: Some(make_attrs(&child)),
                        ino: Some(u32::try_from(entry.ino).unwrap_or(u32::MAX)),
                        generation: Some(child.generation),
                        size: child.size,
                        atime: child.atime,
                        mtime: child.mtime,
                        ctime: child.ctime,
                        crtime: child.crtime,
                        uid: Some(child.uid),
                        deleted_at: None,
                        deleted_seq: None,
                        commit_time: None,
                        name: safe_name,
                        path: full_path.clone(),
                        name_evidence: vec![full_path],
                        runs,
                        kind: "LIVE".into(),
                        status: "LIVE".into(),
                        trusted: child.crc_ok != Some(false),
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
                            details,
                            reused_by: Vec::new(),
                        },
                    };
                    live_plan_by_ino.insert(entry.ino, plans.len());
                    plans.push(FilePlan {
                        event: ev,
                        extents,
                        inline_data,
                        committed_journal: false,
                        journal_crc_ok: false,
                    });
                }
            }
            nodes.push(node);
        }
    }
    LiveTree {
        nodes,
        inos: live_inos,
        blocks: live_blocks,
        plans,
        dirs: live_dirs,
    }
}

fn mark_live_blocks(sb: &Superblock, ext: Extent, set: &mut BTreeSet<u64>) {
    if ext.unwritten || !extent_in_bounds(sb, ext) {
        return;
    }
    let Some((agno, agbno)) = sb.split_fsblock(ext.startblock) else {
        return;
    };
    let Some(base) = sb.agbno_to_daddr_block(agno, agbno) else {
        return;
    };
    for i in 0..ext.blockcount.min(65_536) {
        set.insert(base.saturating_add(i));
    }
}

fn resolve_journal_name(
    ino: u64,
    journal: &JournalData,
    live_dirs: &BTreeMap<u64, String>,
) -> (String, String, NameStatus, Vec<String>) {
    // Prefer a committed directory entry from the journal naming this inode.
    let best = journal
        .dir_entries
        .iter()
        .filter(|e| e.child_ino == ino)
        .max_by_key(|e| (e.committed, e.dir_ino.is_some(), e.lsn));
    if let Some(de) = best {
        let safe = sanitize_component(&de.name);
        let full = if let Some(parent_ino) = de.dir_ino
            && let Some(parent_path) = live_dirs.get(&parent_ino)
        {
            if parent_path == "/" {
                format!("/{safe}")
            } else {
                format!("{parent_path}/{safe}")
            }
        } else {
            format!("/{safe}")
        };
        let status = if de.committed {
            NameStatus::Verified
        } else {
            NameStatus::Estimated
        };
        return (safe, full.clone(), status, vec![full]);
    }
    let fallback = format!("inode_{ino}");
    let path = format!("/lost+found/{fallback}");
    (fallback, path, NameStatus::Fallback, Vec::new())
}

fn collect_journal_deleted(
    media: &mut impl Media,
    sb: &Superblock,
    journal: &JournalData,
    live_inos: &BTreeSet<u64>,
    live_dirs: &BTreeMap<u64, String>,
    warnings: &mut Vec<String>,
) -> Vec<FilePlan> {
    // Select the best pre-deletion regular-file inode snapshot per inode number.
    let mut best_by_ino: BTreeMap<u64, &journal::LogInodeCopy> = BTreeMap::new();
    for copy in &journal.inodes {
        if live_inos.contains(&copy.ino) {
            continue;
        }
        if !copy.inode.is_file() || copy.inode.size == 0 && copy.inode.nlink == 0 {
            continue;
        }
        let has_map = copy.inode.format == L::DINODE_FMT_LOCAL
            || copy.inode.nextents > 0
            || !copy.inode.data_fork.is_empty();
        if !has_map {
            continue;
        }
        let replace = match best_by_ino.get(&copy.ino) {
            None => true,
            Some(prev) => {
                (copy.committed, copy.inode.nlink > 0, copy.lsn)
                    > (prev.committed, prev.inode.nlink > 0, prev.lsn)
            }
        };
        if replace {
            best_by_ino.insert(copy.ino, copy);
        }
    }

    let mut out = Vec::new();
    for (ino, copy) in best_by_ino {
        let (extents, inline_data) = match copy.inode.format {
            L::DINODE_FMT_LOCAL => (Vec::new(), copy.inode.local_data().ok().map(<[u8]>::to_vec)),
            L::DINODE_FMT_EXTENTS | L::DINODE_FMT_BTREE => {
                match copy.inode.data_extents(media, sb) {
                    Ok((exts, ei)) => {
                        warnings.extend(ei);
                        (exts, None)
                    }
                    Err(e) => {
                        warnings.push(format!("XFS_JOURNAL_EXTENTS inode {ino}: {e}"));
                        continue;
                    }
                }
            }
            _ => continue,
        };
        if copy.inode.size > 0 && extents.is_empty() && inline_data.is_none() {
            continue;
        }
        let (name, path, name_status, name_evidence) =
            resolve_journal_name(ino, journal, live_dirs);
        let runs = extents_to_runs(sb, &extents);
        let mut details = vec![format!(
            "recovered from XFS journal log (lsn={}, cycle={}, committed={})",
            copy.lsn, copy.cycle, copy.committed
        )];
        if copy.crc_ok == Some(false) {
            details.push("journal record CRC32C mismatch".into());
        }
        let deleted_seq = u32::try_from(copy.lsn & 0xFFFF_FFFF).ok();
        let ev = Event {
            attributes: Some(make_attrs(&copy.inode)),
            ino: Some(u32::try_from(ino).unwrap_or(u32::MAX)),
            generation: Some(copy.inode.generation),
            size: copy.inode.size,
            atime: copy.inode.atime,
            mtime: copy.inode.mtime,
            ctime: copy.inode.ctime,
            crtime: copy.inode.crtime,
            uid: Some(copy.inode.uid),
            deleted_at: copy.inode.ctime.and_then(|c| u32::try_from(c).ok()),
            deleted_seq,
            commit_time: copy.inode.ctime.and_then(|c| u64::try_from(c).ok()),
            name,
            path,
            name_evidence,
            runs,
            kind: "DELETED".into(),
            status: if copy.committed && copy.crc_ok != Some(false) {
                "VERIFIED".into()
            } else {
                "UNVERIFIED".into()
            },
            trusted: copy.committed && copy.crc_ok != Some(false),
            evidence: Evidence {
                engine: Engine::Journal,
                name_status,
                git_oid: None,
                name_hypotheses: Vec::new(),
                duplicate_group: None,
                orphan_map: None,
                confidence: if copy.committed && copy.crc_ok != Some(false) {
                    "VERIFIED".into()
                } else {
                    "UNVERIFIED".into()
                },
                flags: Vec::new(),
                size_known: true,
                size_exact: true,
                variables: Vec::new(),
                details,
                reused_by: Vec::new(),
            },
        };
        out.push(FilePlan {
            event: ev,
            extents,
            inline_data,
            committed_journal: copy.committed,
            journal_crc_ok: copy.crc_ok != Some(false),
        });
    }
    out
}

fn collect_unlinked_inodes(
    media: &mut impl Media,
    sb: &Superblock,
    agis: &[Agi],
    journal: &JournalData,
    live_dirs: &BTreeMap<u64, String>,
    covered_inos: &BTreeSet<u64>,
    warnings: &mut Vec<String>,
) -> Vec<FilePlan> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut inspected = 0usize;

    for agi in agis {
        // 1) Follow `agi_unlinked[0..64]` chains explicitly.
        let mut unlinked_queue: Vec<u32> = agi.unlinked.clone();
        while let Some(agino) = unlinked_queue.pop() {
            if inspected >= L::MAX_UNLINKED_SCAN {
                break;
            }
            let Some(ino) = sb.make_ino(agi.seqno, agino) else {
                continue;
            };
            if !seen.insert(ino) {
                continue;
            }
            inspected += 1;
            if let Ok(inode) = Inode::read(media, sb, ino) {
                if inode.next_unlinked != L::NULL_AGINO && inode.next_unlinked != agino {
                    unlinked_queue.push(inode.next_unlinked);
                }
                if !covered_inos.contains(&ino)
                    && let Some(plan) =
                        orphan_plan_from_inode(media, sb, ino, &inode, journal, live_dirs, warnings)
                {
                    out.push(plan);
                }
            }
        }

        // 2) Scan inode B+tree chunks for unlinked / freed inode slots with intact extents.
        let (chunks, btree_issues) =
            ag::walk_inobt(media, sb, agi.seqno, agi.root, agi.level, false);
        for bi in btree_issues {
            warnings.push(format!("{} {}", bi.code, bi.detail));
        }
        for chunk in chunks {
            for slot in 0..64u8 {
                if inspected >= L::MAX_UNLINKED_SCAN {
                    break;
                }
                if chunk.is_hole(slot) {
                    continue;
                }
                let Some(agino) = chunk.startino.checked_add(u32::from(slot)) else {
                    continue;
                };
                let Some(ino) = sb.make_ino(chunk.agno, agino) else {
                    continue;
                };
                if covered_inos.contains(&ino) || !seen.insert(ino) {
                    continue;
                }
                inspected += 1;
                let Ok(inode) = Inode::read(media, sb, ino) else {
                    continue;
                };
                let looks_unlinked = chunk.is_free(slot) || inode.mode == 0 || inode.nlink == 0;
                if !looks_unlinked {
                    continue;
                }
                if let Some(plan) =
                    orphan_plan_from_inode(media, sb, ino, &inode, journal, live_dirs, warnings)
                {
                    out.push(plan);
                }
            }
        }
    }
    out
}

fn orphan_plan_from_inode(
    media: &mut impl Media,
    sb: &Superblock,
    ino: u64,
    inode: &Inode,
    journal: &JournalData,
    live_dirs: &BTreeMap<u64, String>,
    warnings: &mut Vec<String>,
) -> Option<FilePlan> {
    if inode.size == 0 {
        return None;
    }
    // Only regular files or cleared (di_mode == 0) slots that still hold an extent/btree map.
    if inode.mode != 0 && !inode.is_file() {
        return None;
    }
    let (extents, inline_data) = match inode.format {
        L::DINODE_FMT_EXTENTS | L::DINODE_FMT_BTREE => {
            if inode.nextents == 0 && inode.format == L::DINODE_FMT_EXTENTS {
                return None;
            }
            match inode.data_extents(media, sb) {
                Ok((exts, ei)) => {
                    if !ei.is_empty() {
                        warnings.extend(ei);
                    }
                    if exts.is_empty() || !exts.iter().all(|e| extent_in_bounds(sb, *e)) {
                        return None;
                    }
                    (exts, None)
                }
                Err(_) => return None,
            }
        }
        L::DINODE_FMT_LOCAL if inode.mode != 0 => {
            (Vec::new(), Some(inode.local_data().ok()?.to_vec()))
        }
        _ => return None,
    };

    let (name, path, name_status, name_evidence) = resolve_journal_name(ino, journal, live_dirs);
    let runs = extents_to_runs(sb, &extents);
    let ev = Event {
        attributes: Some(make_attrs(inode)),
        ino: Some(u32::try_from(ino).unwrap_or(u32::MAX)),
        generation: Some(inode.generation),
        size: inode.size,
        atime: inode.atime,
        mtime: inode.mtime,
        ctime: inode.ctime,
        crtime: inode.crtime,
        uid: Some(inode.uid),
        deleted_at: inode.ctime.and_then(|c| u32::try_from(c).ok()),
        deleted_seq: None,
        commit_time: None,
        name,
        path,
        name_evidence,
        runs,
        kind: "DELETED".into(),
        status: "UNVERIFIED".into(),
        trusted: false,
        evidence: Evidence {
            engine: Engine::Orphan,
            name_status,
            git_oid: None,
            name_hypotheses: Vec::new(),
            duplicate_group: None,
            orphan_map: None,
            confidence: "MAPPED_ORPHAN".into(),
            flags: Vec::new(),
            size_known: true,
            size_exact: true,
            variables: Vec::new(),
            details: vec![format!(
                "unlinked XFS inode {ino} (mode={:#o}, nlink={}) with intact extent map",
                inode.mode, inode.nlink
            )],
            reused_by: Vec::new(),
        },
    };
    Some(FilePlan {
        event: ev,
        extents,
        inline_data,
        committed_journal: false,
        journal_crc_ok: false,
    })
}
