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
    time::{Duration, Instant},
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
            let backup = if fs.compat & 512 != 0 {
                fs.backup_groups.contains(&(group as u32))
            } else {
                fs.ro_compat & 1 == 0
                    || group == 1
                    || [3, 5, 7].iter().any(|&base| {
                        let mut n = group;
                        while n > 1 && n % base == 0 {
                            n /= base
                        }
                        n == 1
                    })
            };
            if group == 0 || backup {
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
const SWEEP_BYTES: u64 = 16 << 30;
const OUTPUT_BYTES: u64 = 1 << 30;
const MAX_CANDIDATES: usize = 4096;

struct Discovery<'a, 'b> {
    recovery: &'a mut Recovery<'b>,
    used: Claimed,
    rows: &'a mut Vec<Candidate>,
    remaining: u64,
    inflate_remaining: u64,
    slots: usize,
    probe_bytes: u64,
    deadline: Instant,
    warnings: BTreeSet<&'static str>,
    clues: &'a mut super::naming::Clues,
}
impl Discovery<'_, '_> {
    fn stopped(&mut self) -> bool {
        let reason = if self.slots == 0 {
            "candidate count limit"
        } else if self.probe_bytes == 0 {
            "format read limit"
        } else if Instant::now() >= self.deadline {
            "time limit"
        } else {
            return false;
        };
        self.warnings.insert(reason);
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
                    self.warnings.insert("AUXILIARY_INFLATE_LIMIT");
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
            self.warnings.insert(if blob.is_some() {
                "AUXILIARY_OUTPUT_LIMIT"
            } else {
                "inferred output size limit"
            });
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
            mtime: None,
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
            },
        };
        self.remaining -= size;
        self.slots -= 1;
        self.rows
            .push(self.recovery.stream(event, &mut io::sink())?);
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

    fn sweep(
        &mut self,
        orphan: bool,
        byte_limit: u64,
        progress: &crate::progress::Progress,
    ) -> Result<()> {
        let fs = self.recovery.0.fs;
        let bs = fs.block_size as usize;
        let mut n = u64::from(fs.first_data_block).max(1);
        let mut buf = vec![0; 1 << 20];
        let end = fs.block_count.min(n + byte_limit / bs as u64);
        let first = n;
        let (phase, label) = if orphan {
            ("orphan_map_blocks", "Searching for orphan maps")
        } else {
            ("free_block_sweep", "Searching free blocks")
        };
        let mut counter = progress.phase(phase, label, end.saturating_sub(first))?;
        if end < fs.block_count {
            self.warnings.insert("free-space scan range limit");
        }
        while n < end && !self.stopped() {
            if !self.used.available(&mut self.recovery.0, n)? {
                n += 1;
                counter.set(n - first)?;
                continue;
            }
            let start = n;
            n += 1;
            while n < end
                && n - start < (buf.len() / bs) as u64
                && self.used.available(&mut self.recovery.0, n)?
            {
                n += 1
            }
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
                                .insert("unreadable removed directory name trace");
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
                        let cross_block = [1024, 2048].into_iter().filter(|&o| o >= bs).any(|o| {
                            ahead
                                .get(o..o + 8)
                                .map_or(bytes.len() == 1 << 20 && n < end, |sig| {
                                    sig == formats::HDF
                                })
                        });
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
    pub(crate) fn discover(
        &mut self,
        j: &Journal,
        rows: &mut Vec<Candidate>,
        clues: &mut super::naming::Clues,
        progress: &crate::progress::Progress,
    ) -> Result<Vec<String>> {
        if self.0.fs.groups > 65536 {
            return Ok(vec!["Inference incomplete: metadata group limit".into()]);
        }
        let mut used = Claimed::default();
        used.reserve_metadata(&mut self.0, j)?;
        for c in rows.iter() {
            for r in &c.event.runs {
                used.add(r.physical, r.physical + r.length)
            }
        }
        let remaining = self.0.fs.block_count * u64::from(self.0.fs.block_size);
        let mut scan = Discovery {
            recovery: self,
            used,
            rows,
            remaining: remaining.min(OUTPUT_BYTES),
            inflate_remaining: remaining.min(OUTPUT_BYTES),
            slots: MAX_CANDIDATES,
            probe_bytes: OUTPUT_BYTES,
            deadline: Instant::now() + Duration::from_secs(180),
            warnings: BTreeSet::new(),
            clues,
        };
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
        scan.sweep(true, SWEEP_BYTES, progress)?;
        scan.sweep(false, SWEEP_BYTES, progress)?;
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
    use std::process::Command;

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
        let mut recovery =
            Recovery::for_dump(&mut reader, &fs, &crate::progress::Progress::new(false)).unwrap();
        let mut rows = Vec::new();
        let mut scan = Discovery {
            recovery: &mut recovery,
            rows: &mut rows,
            clues: &mut Default::default(),
            used: Claimed::default(),
            remaining: OUTPUT_BYTES,
            inflate_remaining: OUTPUT_BYTES,
            slots: MAX_CANDIDATES,
            probe_bytes: OUTPUT_BYTES,
            deadline: Instant::now() + Duration::from_secs(180),
            warnings: BTreeSet::new(),
        };
        scan.sweep(
            false,
            u64::from(fs.block_size),
            &crate::progress::Progress::new(false),
        )
        .unwrap();
        assert!(scan.rows.is_empty());
        assert!(scan.warnings.contains("free-space scan range limit"));
        scan.deadline = Instant::now();
        scan.sweep(false, SWEEP_BYTES, &crate::progress::Progress::new(false))
            .unwrap();
        assert!(scan.rows.is_empty());
        assert!(scan.warnings.contains("time limit"));
    }
}
