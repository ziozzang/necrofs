//! Infer candidates from orphan metadata, then from unclaimed free space.
use super::{
    formats::{self, Analysis},
    history::{Engine, Event, Evidence, OrphanMap},
    jbd2::Journal,
    mapping::{self, Run},
    recovery::{Candidate, Recovery},
    volume::{Volume, invalid},
};
use crate::error::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    time::Instant,
};

/// Disjoint half-open physical ranges, including filesystem metadata and prior candidates.
#[derive(Default)]
struct Claimed(BTreeMap<u64, u64>);
impl Claimed {
    fn contains(&self, n: u64) -> bool {
        self.0
            .range(..=n)
            .next_back()
            .is_some_and(|(_, end)| *end > n)
    }
    fn add(&mut self, mut start: u64, mut end: u64) {
        if let Some((&s, &e)) = self.0.range(..=start).next_back()
            && e >= start
        {
            start = s;
            end = end.max(e);
            self.0.remove(&s);
        }
        while let Some((&s, &e)) = self.0.range(start..=end).next() {
            self.0.remove(&s);
            end = end.max(e);
        }
        self.0.insert(start, end);
    }
    fn available(&self, vol: &mut Volume<'_>, block: u64) -> Result<bool> {
        Ok(!self.contains(block) && !vol.block_allocated(block)?)
    }
    fn reserve_metadata(&mut self, vol: &mut Volume<'_>, journal: &Journal) -> Result<()> {
        let fs = vol.fs;
        let bs = u64::from(fs.block_size);
        let table_blocks = (u64::from(fs.inodes_per_group) * u64::from(fs.inode_size)).div_ceil(bs);
        let desc = (fs.groups * u64::from(fs.descriptor_size)).div_ceil(bs);
        for group in 0..fs.groups {
            let g = vol.group(group)?;
            for (start, len) in [
                (g.inode_table, table_blocks),
                (g.inode_bitmap, 1),
                (g.block_bitmap, 1),
            ] {
                vol.offset(start)?;
                let end = start
                    .checked_add(len)
                    .filter(|n| *n <= fs.block_count)
                    .ok_or_else(|| invalid("metadata range exceeds filesystem"))?;
                self.add(start, end);
            }
            if group == 0 || fs.has_backup(group) {
                let start = u64::from(fs.first_data_block) + group * u64::from(fs.blocks_per_group);
                self.add(start, start + 1 + desc + u64::from(fs.reserved_gdt));
            }
        }
        for r in &journal.map {
            self.add(r.physical, r.physical + r.length)
        }
        Ok(())
    }
}

fn append(runs: &mut Vec<Run>, logical: u64, physical: u64, length: u64) {
    if let Some(last) = runs.last_mut()
        && last.logical + last.length == logical
        && last.physical + last.length == physical
    {
        last.length += length;
    } else {
        runs.push(Run {
            logical,
            physical,
            length,
            unwritten: false,
        })
    }
}

// A prefix read stops before every allocated, missing, unwritten or previously claimed block.
fn prefix(
    vol: &mut Volume<'_>,
    used: &Claimed,
    runs: &[Run],
    mut at: u64,
    count: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let bs = u64::from(vol.fs.block_size);
    while out.len() < count {
        let logical = at / bs;
        let idx = runs.partition_point(|r| r.logical + r.length <= logical);
        let Some(r) = runs
            .get(idx)
            .filter(|r| r.logical <= logical && !r.unwritten)
        else {
            break;
        };
        let block = r.physical + (logical - r.logical);
        if !used.available(vol, block)? {
            break;
        }
        let within = at % bs;
        let n = (count - out.len()).min((bs - within) as usize);
        let offset = vol.offset(block)? + within;
        let old = out.len();
        out.resize(old + n, 0);
        vol.read_at(offset, &mut out[old..])?;
        at += n as u64;
    }
    Ok(out)
}

fn indirect(bytes: &[u8], home: u64, limit: u64) -> Option<Vec<Run>> {
    let mut ptrs = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| u64::from(u32::from_le_bytes(*p)));
    let p = ptrs.next()?;
    // On ext3 the pointer block may be interposed between direct data and P.
    let start = p.checked_sub(12 + u64::from(home.checked_add(1) == Some(p)))?;
    if start == 0 || p >= limit {
        return None;
    }
    let mut runs = Vec::new();
    append(&mut runs, 0, start, 12);
    let mut seen = std::collections::BTreeSet::new();
    let mut ascending = 0;
    let mut prev = 0;
    let mut count = 0;
    for (i, n) in std::iter::once(p).chain(ptrs).enumerate() {
        if n == 0 {
            continue;
        }
        if n >= limit || n == home || (start..start + 12).contains(&n) || !seen.insert(n) {
            return None;
        }
        ascending += usize::from(n > prev);
        prev = n;
        count += 1;
        append(&mut runs, 12 + i as u64, n, 1);
    }
    (ascending * 2 > count).then_some(runs)
}

// Budgets apply to inference only. Journal-backed rows have already been collected.
// A full scan covers every block group. It has no wall-clock limit: an interrupted
// scan continues from its last block-group checkpoint instead.
const SWEEP_BYTES: u64 = u64::MAX;

/// Bounds of the free-space search. They apply to inferred files only and can be raised
/// on the command line. A search that reaches one says so in its warnings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Limits {
    /// Most files inferred from free space.
    pub files: usize,
    /// Most bytes of inferred files in total, and most bytes read to test file formats.
    pub bytes: u64,
}

impl Limits {
    pub(crate) const FILES: usize = 4096;
    pub(crate) const BYTES: u64 = 1 << 30;
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            files: Self::FILES,
            bytes: Self::BYTES,
        }
    }
}

/// Blocks that neither search stage can act on, noted while the source was hashed:
/// the first 128 bytes are zero and no HDF5 signature sits at byte 512, 1024 or 2048.
/// A read of free space that holds only such blocks is skipped. The result is the same,
/// because the search would have looked at each of them and moved on.
pub(crate) struct QuietBlocks {
    block_size: usize,
    bits: Vec<u64>,
    pending: Vec<u8>,
    seen: u64,
}

impl QuietBlocks {
    /// Largest map kept in memory: one bit per block, 64 MiB for 2 TiB of 4 KiB blocks.
    const MAX_WORDS: u64 = (64 << 20) / 8;

    /// Prepare a map for a source of `length` bytes, or none when it would be too large.
    pub(crate) fn new(block_size: u32, length: u64) -> Option<Self> {
        let blocks = length / u64::from(block_size);
        let words = blocks.div_ceil(64);
        (words <= Self::MAX_WORDS).then(|| Self {
            block_size: block_size as usize,
            bits: vec![0; words as usize],
            pending: Vec::new(),
            seen: 0,
        })
    }

    fn quiet(block: &[u8]) -> bool {
        block.iter().take(128).all(|b| *b == 0)
            && ![512, 1024, 2048]
                .iter()
                .any(|&o| block.get(o..o + 8) == Some(formats::HDF))
    }

    /// Feed the next bytes of the source in order. Pieces need not end on block boundaries.
    pub(crate) fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let (block, rest) = if self.pending.is_empty() && bytes.len() >= self.block_size {
                bytes.split_at(self.block_size)
            } else {
                let take = (self.block_size - self.pending.len()).min(bytes.len());
                self.pending.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                if self.pending.len() < self.block_size {
                    return;
                }
                let full = std::mem::take(&mut self.pending);
                self.mark(Self::quiet(&full));
                continue;
            };
            self.mark(Self::quiet(block));
            bytes = rest;
        }
    }

    fn mark(&mut self, quiet: bool) {
        if quiet && let Some(word) = self.bits.get_mut((self.seen / 64) as usize) {
            *word |= 1 << (self.seen % 64);
        }
        self.seen += 1;
    }

    /// Report whether every block in `start..end` was seen and is quiet.
    fn all_quiet(&self, start: u64, end: u64) -> bool {
        end <= self.seen
            && (start..end).all(|n| {
                self.bits
                    .get((n / 64) as usize)
                    .is_some_and(|word| word & (1 << (n % 64)) != 0)
            })
    }
}

/// Everything the free-space search carries from one block group to the next.
/// Restoring it and the candidates found so far continues the search exactly.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SweepState {
    /// 0 searches orphan maps, 1 searches free blocks.
    pub stage: u8,
    /// First block not yet examined in this stage. Always a block-group boundary.
    pub next_block: u64,
    remaining: u64,
    inflate_remaining: u64,
    slots: usize,
    probe_bytes: u64,
    warnings: Vec<String>,
    clues: serde_json::Value,
    /// Candidates inferred so far. They are stored beside this state.
    pub inferred: usize,
    /// The bounds the search was started with. A search is continued only with the same.
    pub limits: Limits,
}

/// View of the search at a block-group boundary, handed to the checkpoint hook.
pub(crate) struct Boundary<'a> {
    pub groups_done: u64,
    pub groups_total: u64,
    /// Every candidate so far: journal rows first, inferred rows after them.
    pub rows: &'a [Candidate],
    pub journal_rows: usize,
    stage: u8,
    next_block: u64,
    budgets: [u64; 4],
    limits: Limits,
    warnings: &'a BTreeSet<String>,
    clues: &'a super::naming::Clues,
}

impl Boundary<'_> {
    /// Serialize the search state. Costly, so hooks call it only when they checkpoint.
    pub(crate) fn state(&self) -> SweepState {
        let [remaining, inflate_remaining, slots, probe_bytes] = self.budgets;
        SweepState {
            stage: self.stage,
            next_block: self.next_block,
            remaining,
            inflate_remaining,
            slots: slots as usize,
            probe_bytes,
            warnings: self.warnings.iter().cloned().collect(),
            clues: self.clues.snapshot(),
            inferred: self.rows.len() - self.journal_rows,
            limits: self.limits,
        }
    }
}

/// What an earlier pass hands to the free-space search.
#[derive(Default)]
pub(crate) struct Earlier<'a> {
    /// State of an interrupted search to continue from.
    pub resume: Option<SweepState>,
    /// Blocks the hash pass found empty of anything the search acts on.
    pub quiet: Option<&'a QuietBlocks>,
    /// Bounds of the search.
    pub limits: Limits,
}

pub(crate) type Hook<'a> = &'a mut dyn FnMut(&mut Recovery<'_>, &Boundary<'_>) -> Result<()>;

struct Discovery<'a, 'b> {
    recovery: &'a mut Recovery<'b>,
    used: Claimed,
    rows: &'a mut Vec<Candidate>,
    remaining: u64,
    inflate_remaining: u64,
    slots: usize,
    probe_bytes: u64,
    deadline: Option<Instant>,
    warnings: BTreeSet<String>,
    clues: &'a mut super::naming::Clues,
    journal_rows: usize,
    quiet: Option<&'a QuietBlocks>,
    limits: Limits,
    progress: &'a crate::progress::Progress,
}
impl Discovery<'_, '_> {
    fn stopped(&mut self) -> bool {
        if self.progress.should_stop() {
            return true;
        }
        let reason = if self.slots == 0 {
            "candidate count limit"
        } else if self.probe_bytes == 0 {
            "format read limit"
        } else if self.deadline.is_some_and(|at| Instant::now() >= at) {
            "time limit"
        } else {
            return false;
        };
        self.warnings.insert(reason.into());
        true
    }
    fn candidate(
        &mut self,
        map: Vec<Run>,
        orphan_map: Option<OrphanMap>,
        infer_direct: bool,
        cached: Option<&[u8]>,
        cross_block: bool,
    ) -> Result<bool> {
        if self.stopped() {
            return Ok(false);
        }
        let mut engine = if orphan_map.is_some() {
            Engine::Orphan
        } else {
            Engine::Carve
        };
        let raw = engine == Engine::Orphan && !infer_direct;
        let Some(first_run) = map.first() else {
            return Ok(false);
        };
        let first = first_run.physical;
        let vol = &mut self.recovery.0;
        if first_run.logical != 0 || self.used.contains(first) {
            return Ok(false);
        }
        let bs = u64::from(vol.fs.block_size);
        let capacity = map.last().map_or(0, |r| (r.logical + r.length) * bs);
        let readable_header = !first_run.unwritten && !vol.block_allocated(first)?;
        let mut blob = None;
        let a = if !readable_header || orphan_map.as_ref().is_some_and(|m| m.logical_start != 0) {
            None // Reallocated data and interior leaves cannot supply a file header.
        } else {
            let owned;
            let start = if let Some(block) = cached {
                block
            } else {
                owned = vol.block(first)?;
                &owned
            };
            if engine == Engine::Carve
                && matches!(start.get(..2), Some([0x78, 0x01 | 0x5e | 0x9c | 0xda]))
            {
                let mut at = 0;
                blob = super::auxiliary::probe_blob(&mut self.inflate_remaining, || {
                    if self.probe_bytes < bs {
                        self.probe_bytes = 0;
                        return Ok(Vec::new());
                    }
                    self.probe_bytes -= bs;
                    if at == 0 {
                        at = start.len() as u64;
                        return Ok(start.to_vec());
                    }
                    let chunk = prefix(vol, &self.used, &map, at, bs as usize)?;
                    at += chunk.len() as u64;
                    Ok(chunk)
                })?;
                if blob.is_none() && self.inflate_remaining == 0 {
                    self.warnings.insert("AUXILIARY_INFLATE_LIMIT".into());
                }
            }
            if let Some(b) = &blob {
                engine = Engine::Auxiliary;
                Some(Analysis {
                    ext: "blob",
                    size: Some(b.payload.len() as u64),
                    complete: true,
                    variables: Vec::new(),
                })
            } else if engine == Engine::Carve && start.starts_with(b"b0VIM") {
                engine = Engine::Auxiliary;
                Some(Analysis {
                    ext: "swp",
                    size: Some(bs),
                    complete: false,
                    variables: Vec::new(),
                })
            } else {
                formats::analyze(start, capacity, cross_block, |at, n| {
                    if self.probe_bytes < n as u64 {
                        self.probe_bytes = 0;
                        return Ok(Vec::new());
                    }
                    self.probe_bytes -= n as u64;
                    if let Ok(begin) = usize::try_from(at)
                        && let Some(slice) =
                            begin.checked_add(n).and_then(|end| start.get(begin..end))
                    {
                        return Ok(slice.to_vec());
                    }
                    prefix(vol, &self.used, &map, at, n)
                })?
            }
        };
        if self.stopped() {
            return Ok(false);
        }
        let vol = &mut self.recovery.0;
        let mut a = match a {
            Some(a) => a,
            None if raw => Analysis {
                ext: "bin",
                size: None,
                complete: false,
                variables: Vec::new(),
            },
            None => return Ok(false),
        };
        // An interior break in text cannot shorten a separately surviving map.
        if raw && !a.complete && !matches!(a.ext, "mat" | "npy" | "h5") {
            a.size = None;
        }
        let size = a.size.unwrap_or(if engine == Engine::Orphan {
            capacity
        } else {
            bs
        });
        if infer_direct {
            // A file ending within its direct blocks cannot corroborate an indirect map.
            if size <= 12 * bs {
                return Ok(false);
            }
            // A lone pointer is weak evidence. Require an independent format length
            // and a complete, unclaimed prefix before reserving any of the blocks.
            if capacity == 13 * bs {
                if !a.complete || !matches!(a.ext, "npy" | "mat" | "h5") {
                    return Ok(false);
                }
                for r in &map {
                    for block in r.physical..r.physical + r.length {
                        if !self.used.available(vol, block)? {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        if (size == 0 && blob.is_none())
            || blob.as_ref().map_or(size, |b| b.compressed) > capacity
            || size > vol.fs.block_count * bs
            || size.div_ceil(bs) > 1u64 << 32
        {
            return Ok(false);
        }
        if size > self.remaining {
            self.warnings.insert(
                if blob.is_some() {
                    "AUXILIARY_OUTPUT_LIMIT"
                } else {
                    "inferred output size limit"
                }
                .into(),
            );
            return Ok(false);
        }
        let blocks = blob.as_ref().map_or(size, |b| b.compressed).div_ceil(bs);
        let mut runs = Vec::new();
        for r in map {
            if r.logical >= blocks {
                break;
            }
            for offset in 0..r.length.min(blocks - r.logical) {
                let block = r.physical + offset;
                if !r.unwritten && self.used.available(vol, block)? {
                    append(&mut runs, r.logical + offset, block, 1);
                    self.used.add(block, block + 1);
                }
            }
        }
        if runs.is_empty() {
            return Ok(false);
        }
        let complete = a.complete && runs.iter().map(|r| r.length).sum::<u64>() == blocks;
        let confidence = match engine {
            Engine::Orphan => "MAPPED_ORPHAN",
            _ if complete && matches!(a.ext, "npy" | "mat" | "h5") => "HIGH_STRUCTURAL",
            _ => "HEURISTIC",
        };
        let mut flags = vec!["LOW_CONFIDENCE".into()];
        if let Some(m) = &orphan_map {
            flags.push(
                if m.journal_seq.is_some() {
                    "JOURNAL_MAP"
                } else {
                    "FREE_MAP"
                }
                .into(),
            );
        }
        if engine != Engine::Orphan || infer_direct {
            flags.push("CONTIG_ASSUMED".into())
        }
        let name = format!("block-{first}.{}", a.ext);
        let event = Event {
            attributes: None,
            ino: None,
            generation: None,
            size,
            atime: None,
            mtime: None,
            ctime: None,
            crtime: None,
            uid: None,
            deleted_at: None,
            deleted_seq: None,
            commit_time: None,
            path: format!("/recovered/{name}"),
            name,
            name_evidence: vec!["OFFSET".into()],
            runs,
            kind: "INFERRED".into(),
            status: "UNVERIFIED".into(),
            trusted: false,
            evidence: Evidence {
                engine,
                git_oid: blob.map(|b| b.oid),
                name_hypotheses: Vec::new(),
                name_status: super::naming::NameStatus::Fallback,
                duplicate_group: None,
                confidence: confidence.into(),
                orphan_map,
                flags,
                size_known: complete,
                size_exact: false,
                variables: a.variables,
                details: Vec::new(),
                reused_by: Vec::new(),
            },
        };
        self.remaining -= size;
        self.slots -= 1;
        let cand = self.recovery.stream(event, &mut io::sink())?;
        self.progress.emit_candidate(&cand);
        self.rows.push(cand);
        Ok(true)
    }
    fn orphan(&mut self, home: u64, bytes: &[u8], journal_seq: Option<u32>) -> Result<()> {
        let vol = &mut self.recovery.0;
        if home == 0
            || self.used.contains(home)
            || (journal_seq.is_none() && vol.block_allocated(home)?)
        {
            return Ok(());
        }
        let extent = vol.fs.incompat & 64 != 0 && bytes.starts_with(&[0x0a, 0xf3]);
        let map = if extent {
            mapping::orphan_leaf(vol, bytes)
        } else if vol.fs.incompat & 64 == 0 {
            indirect(bytes, home, vol.fs.block_count)
        } else {
            None
        };
        if let Some(mut map) = map {
            if map
                .iter()
                .any(|r| (r.physical..r.physical + r.length).contains(&home))
            {
                return Ok(());
            }
            let Some(first) = map.first() else {
                return Ok(());
            };
            let logical_start = first.logical;
            for r in &mut map {
                r.logical -= logical_start
            }
            let source = OrphanMap {
                map_block: home,
                assumed_prefix_blocks: (!extent).then_some(12),
                journal_seq,
                logical_start,
            };
            if self.candidate(map, Some(source), !extent, None, true)? {
                self.used.add(home, home + 1)
            }
        }
        Ok(())
    }

    /// Search one stage from `resume_at` (or the first data block), one block group at a time.
    /// Reads never cross a group boundary, so a search resumed at a boundary reads the same chunks.
    fn sweep(
        &mut self,
        orphan: bool,
        byte_limit: u64,
        resume_at: Option<u64>,
        progress: &crate::progress::Progress,
        hook: Hook<'_>,
    ) -> Result<()> {
        let fs = self.recovery.0.fs;
        let bs = fs.block_size as usize;
        let first = u64::from(fs.first_data_block).max(1);
        let origin = u64::from(fs.first_data_block);
        let per = u64::from(fs.blocks_per_group);
        let mut n = resume_at.unwrap_or(first).max(first);
        let mut buf = vec![0; 1 << 20];
        let end = fs
            .block_count
            .min(first.saturating_add(byte_limit / bs as u64));
        let (phase, label) = if orphan {
            ("orphan_map_blocks", "Searching for orphan maps")
        } else {
            ("free_block_sweep", "Searching free blocks")
        };
        let mut counter = progress.phase(phase, label, end.saturating_sub(first))?;
        if end < fs.block_count {
            self.warnings.insert("free-space scan range limit".into());
        }
        let mut reported = n;
        while n < end && !self.stopped() {
            self.progress.set_current_offset(n * bs as u64);
            if n != reported && (n - origin).is_multiple_of(per) {
                reported = n;
                let boundary = Boundary {
                    groups_done: (n - origin) / per,
                    groups_total: fs.groups,
                    rows: self.rows,
                    journal_rows: self.journal_rows,
                    stage: u8::from(!orphan),
                    next_block: n,
                    budgets: [
                        self.remaining,
                        self.inflate_remaining,
                        self.slots as u64,
                        self.probe_bytes,
                    ],
                    limits: self.limits,
                    warnings: &self.warnings,
                    clues: self.clues,
                };
                hook(self.recovery, &boundary)?;
            }
            // First block of the next group. Group sizes were validated at bootstrap.
            let group_end = end.min(origin + ((n - origin) / per + 1) * per);
            if !self.used.available(&mut self.recovery.0, n)? {
                n += 1;
                counter.set(n - first)?;
                continue;
            }
            let start = n;
            n += 1;
            while n < group_end
                && n - start < (buf.len() / bs) as u64
                && self.used.available(&mut self.recovery.0, n)?
            {
                n += 1
            }
            // Nothing in this stretch can start a candidate or hold a clue, and it is not
            // replaced by a journal copy: skip the read. The hash pass has read it already.
            if self.quiet.is_some_and(|quiet| quiet.all_quiet(start, n))
                && !self.recovery.0.overlaid(start, n)
            {
                counter.set(n - first)?;
                continue;
            }
            // The chunk ended at the buffer or group limit, not at an unavailable block.
            let cut = n < end && (n - start == (buf.len() / bs) as u64 || n == group_end);
            let bytes = &mut buf[..(n - start) as usize * bs];
            self.recovery.0.read_at(start * bs as u64, bytes)?;
            for (i, block) in bytes.chunks_exact(bs).enumerate() {
                if self.stopped() {
                    return Ok(());
                }
                let addr = start + i as u64;
                if self.used.contains(addr) {
                    continue;
                }
                if orphan {
                    if block.starts_with(&[0x0a, 0xf3])
                        || fs.incompat & 64 == 0 && block[..4] != [0; 4]
                    {
                        self.orphan(addr, block, None)?;
                    }
                } else {
                    super::naming::optional_trace(
                        self.clues
                            .directory_names
                            .inspect(&mut self.recovery.0, addr, block),
                        || {
                            self.warnings
                                .insert("unreadable removed directory name trace".into());
                        },
                    )?;
                    self.clues.pyc_block(addr, block);
                    // An HDF5 user block may be all zero, including on 1 KiB Ext.
                    let cross = bs <= 2048 && block.starts_with(formats::HDF);
                    if cross {
                        for offset in [1024, 2048].into_iter().filter(|n| n % bs == 0) {
                            if let Some(base) =
                                addr.checked_sub((offset / bs) as u64).filter(|b| *b > 0)
                                && self.used.available(&mut self.recovery.0, base)?
                            {
                                self.contiguous(base, None, true)?;
                            }
                        }
                    }
                    if block[..128].iter().any(|&b| b != 0)
                        || [512, 1024, 2048]
                            .iter()
                            .any(|&o| block.get(o..o + 8) == Some(formats::HDF))
                    {
                        // A printable user block could itself look like a script. Check
                        // the buffered signature before accepting the shorter text file.
                        let ahead = &bytes[i * bs..];
                        let cross_block = [1024, 2048]
                            .into_iter()
                            .filter(|&o| o >= bs)
                            .any(|o| ahead.get(o..o + 8).map_or(cut, |sig| sig == formats::HDF));
                        self.contiguous(addr, Some(block), cross_block)?;
                    }
                }
            }
            counter.set(n - first)?;
        }
        Ok(())
    }
    fn contiguous(&mut self, start: u64, cached: Option<&[u8]>, cross_block: bool) -> Result<()> {
        let run = Run {
            logical: 0,
            physical: start,
            length: self.recovery.0.fs.block_count - start,
            unwritten: false,
        };
        self.candidate(vec![run], None, false, cached, cross_block)?;
        Ok(())
    }
}
impl Recovery<'_> {
    /// Append orphan and carved candidates after reserving journal-backed file mappings.
    /// `resume` continues a search from the block-group boundary it recorded. `rows` must then
    /// hold the journal rows followed by the candidates inferred before that boundary.
    /// `hook` runs at every block-group boundary and may stop the search by failing.
    pub(crate) fn discover(
        &mut self,
        j: &Journal,
        rows: &mut Vec<Candidate>,
        clues: &mut super::naming::Clues,
        progress: &crate::progress::Progress,
        earlier: Earlier<'_>,
        hook: Hook<'_>,
    ) -> Result<Vec<String>> {
        let Earlier {
            resume,
            quiet,
            limits,
        } = earlier;
        if self.0.fs.groups > 65536 {
            return Ok(vec!["Inference incomplete: metadata group limit".into()]);
        }
        let mut used = Claimed::default();
        used.reserve_metadata(&mut self.0, j)?;
        for c in rows.iter() {
            for r in &c.event.runs {
                used.add(r.physical, r.physical + r.length)
            }
            // An accepted orphan map also keeps its own block.
            if let Some(map) = &c.event.evidence.orphan_map {
                used.add(map.map_block, map.map_block + 1)
            }
        }
        let remaining = self.0.fs.block_count * u64::from(self.0.fs.block_size);
        let journal_rows = rows.len() - resume.as_ref().map_or(0, |state| state.inferred);
        let mut scan = Discovery {
            recovery: self,
            used,
            rows,
            remaining: remaining.min(limits.bytes),
            inflate_remaining: remaining.min(limits.bytes),
            slots: limits.files,
            probe_bytes: limits.bytes,
            deadline: None,
            warnings: BTreeSet::new(),
            clues,
            journal_rows,
            quiet,
            limits,
            progress,
        };
        let mut stage = 0;
        let mut resume_at = None;
        if let Some(state) = resume {
            if state.stage > 1 || state.inferred > scan.rows.len() {
                return Err(invalid("unusable scan progress state"));
            }
            scan.remaining = state.remaining;
            scan.inflate_remaining = state.inflate_remaining;
            scan.slots = state.slots;
            scan.probe_bytes = state.probe_bytes;
            scan.warnings = state.warnings.into_iter().collect();
            *scan.clues = super::naming::Clues::restore(state.clues)?;
            stage = state.stage;
            resume_at = Some(state.next_block);
        } else {
            for tx in j.transactions.iter().rev().filter(|t| t.committed) {
                for c in tx.copies.iter().rev().filter(|c| {
                    c.csum_ok != Some(false)
                        && matches!(c.class, "extent" | "possible_indirect" | "data")
                }) {
                    if scan.stopped() {
                        break;
                    }
                    scan.orphan(c.fs_block, &c.bytes, Some(tx.seq))?;
                }
            }
        }
        if stage == 0 {
            scan.sweep(true, SWEEP_BYTES, resume_at.take(), progress, hook)?;
        }
        scan.sweep(false, SWEEP_BYTES, resume_at, progress, hook)?;
        Ok(scan
            .warnings
            .into_iter()
            .map(|reason| format!("Inference incomplete: {reason}"))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fs_ext::superblock::Superblock, safety::reader::BlockReader};
    use std::{process::Command, time::Duration};

    #[test]
    fn quiet_blocks_are_exactly_those_the_search_passes_over() {
        let mut map = QuietBlocks::new(4096, 8 * 4096).unwrap();
        let mut disk = vec![0u8; 8 * 4096];
        disk[4096 + 127] = 1; // last byte the free-block search looks at
        disk[2 * 4096 + 128] = 1; // one byte later: still quiet
        disk[3 * 4096 + 512..3 * 4096 + 520].copy_from_slice(formats::HDF);
        disk[4 * 4096 + 2048..4 * 4096 + 2056].copy_from_slice(formats::HDF);
        disk[5 * 4096] = 0x0a; // an extent leaf starts with 0a f3
        // Pieces that do not end on block boundaries give the same map.
        for piece in disk.chunks(1000) {
            map.feed(piece);
        }
        let quiet: Vec<bool> = (0..8).map(|n| map.all_quiet(n, n + 1)).collect();
        assert_eq!(quiet, [true, false, true, false, false, false, true, true]);
        assert!(map.all_quiet(6, 8) && !map.all_quiet(2, 4));
        // A block that was never hashed is not quiet.
        assert!(!map.all_quiet(7, 9));
        assert!(QuietBlocks::new(1024, 1 << 50).is_none());
    }

    #[test]
    fn sweep_range_and_deadline_stop_before_later_free_blocks() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("source.img");
        assert!(
            Command::new("zstd")
                .args(["-qd", "tests/fixtures/stage5/S3/deleted.img.zst", "-o"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let mut reader = BlockReader::open(&path, &path.metadata().unwrap()).unwrap();
        let fs = Superblock::read(&mut reader).unwrap();
        let quiet = crate::progress::Progress::new(false);
        let mut recovery = Recovery::for_dump(&mut reader, &fs, &quiet).unwrap();
        let mut rows = Vec::new();
        let mut scan = Discovery {
            recovery: &mut recovery,
            rows: &mut rows,
            clues: &mut Default::default(),
            used: Claimed::default(),
            remaining: Limits::BYTES,
            inflate_remaining: Limits::BYTES,
            slots: Limits::FILES,
            probe_bytes: Limits::BYTES,
            deadline: Some(Instant::now() + Duration::from_secs(180)),
            warnings: BTreeSet::new(),
            journal_rows: 0,
            quiet: None,
            limits: Limits::default(),
            progress: &quiet,
        };
        scan.sweep(
            false,
            u64::from(fs.block_size),
            None,
            &quiet,
            &mut |_, _| Ok(()),
        )
        .unwrap();
        assert!(scan.rows.is_empty());
        assert!(scan.warnings.contains("free-space scan range limit"));
        scan.deadline = Some(Instant::now());
        scan.sweep(false, SWEEP_BYTES, None, &quiet, &mut |_, _| Ok(()))
            .unwrap();
        assert!(scan.rows.is_empty());
        assert!(scan.warnings.contains("time limit"));
    }
}
