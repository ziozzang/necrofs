use crate::progress::Progress;
use crate::{
    catalog::{self, Coverage, Region, Resume, Snapshot},
    cli::{Dump, Scan, TargetKind},
    error::{Error, Result},
    export::{self, Destination, ExpectedFile, names},
    fs_ext::{
        Boundary, Earlier, Effort, QuietBlocks, SweepState, history,
        recovery::{Candidate, Recovery},
        superblock::Superblock,
    },
    safety::{
        access::Access,
        guard::Source,
        platform::identity::{self, Sameness},
        reader::{BlockReader, Pace},
    },
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, FileTimes},
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, UNIX_EPOCH},
};

/// Notices a source that changes while it is read: its mount state, its identity and
/// the raw bytes of the primary superblock, which every read-write mount updates.
pub(crate) struct Sentinel<'a> {
    source: &'a Source,
    superblock: Vec<u8>,
    /// Where the watched bytes start: the Ext superblock, or the FAT boot area.
    at: u64,
}

impl<'a> Sentinel<'a> {
    /// Remember the source as it is before the first read phase.
    pub(crate) fn new(source: &'a Source, reader: &mut BlockReader) -> Result<Self> {
        Self::watch(source, reader, 1024, 1024)
    }

    /// Watch `len` bytes at `at` instead of the Ext superblock. FAT and exFAT keep their
    /// mount state in the boot sector, FSInfo and the first FAT entries.
    pub(crate) fn watch(
        source: &'a Source,
        reader: &mut BlockReader,
        at: u64,
        len: usize,
    ) -> Result<Self> {
        let mut superblock = vec![0; len];
        reader.read(at, &mut superblock)?;
        Ok(Self {
            source,
            superblock,
            at,
        })
    }

    /// Fail when the source no longer is what the first look showed. Call between read
    /// phases and before reporting. The caller discards its results on failure.
    pub(crate) fn check(&self, reader: &mut BlockReader) -> Result<()> {
        self.verify(|out| reader.read(self.at, out))
    }

    fn verify(&self, read: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<()> {
        let mut now = vec![0; self.superblock.len()];
        if let Err(changed) = self.source.recheck() {
            // A disk that was pulled out loses its path first, which looks like any other
            // change of the source. A read through the open device tells the two apart.
            return Err(match read(&mut now) {
                Err(gone @ Error::Gone(_)) => gone,
                _ => changed,
            });
        }
        read(&mut now)?;
        if now != self.superblock {
            return Err(Error::Invalid(
                "source changed while it was being read: the superblock is different. The results were discarded."
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Seconds between scan checkpoints. Group boundaries inside the interval are skipped.
const CHECKPOINT_SECONDS: u64 = 2;

/// How a full scan may use its progress file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// In-memory scan (filter, dry run): nothing is written and nothing is continued.
    Nothing,
    /// Write checkpoints at most every few seconds and continue an interrupted scan.
    Progress,
    /// Tests: checkpoint at every block group and stop after this many of them.
    #[cfg(test)]
    StopAfter(u64),
}

pub(crate) struct Evidence {
    pub(crate) source: Source,
    pub(crate) reader: BlockReader,
    pub(crate) fs: Superblock,
    access: Access,
}

/// Chunks the reading thread may hold ahead of the hashing thread.
const READ_AHEAD: usize = 4;

/// Build a CLI progress reporter configured for `output` (including NDJSON streaming when `--stream` is set).
pub(crate) fn scan_progress(opts: &Scan, output: crate::agent::Output) -> Progress {
    let mut progress = Progress::from_output(output);
    if let Some(limit) = output.stop_after {
        let stop_filter = opts.clone();
        progress.set_stop_after_with_filter(limit, move |c| catalog::selected(&stop_filter, c));
    }
    if output.stream {
        let filter = opts.clone();
        progress.set_candidate_sink(move |c| {
            if !catalog::selected(&filter, c) {
                return;
            }
            if let Ok(mut val) = serde_json::to_value(c) {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("event".into(), serde_json::Value::String("file".into()));
                }
                let _ = crate::json(&val);
            }
        });
    }
    progress
}

/// Hash the selected bytes front to back. One thread reads ahead in large sequential reads
/// whose size follows the measured speed; this thread hashes. At most `READ_AHEAD` + 2
/// chunks of `Pace::MAX` bytes exist at a time. The digest does not depend on the chunking.
pub(crate) fn digest(
    reader: &mut BlockReader,
    progress: &Progress,
    mut quiet: Option<&mut QuietBlocks>,
) -> Result<String> {
    let total = reader.length;
    progress.attach_reader(reader);
    progress.set_total_bytes(total);
    let mut hash = Sha256::new();
    let mut phase = progress.phase("source_hash_bytes", "Hashing source bytes", total)?;
    let (ready, queue) = std::sync::mpsc::sync_channel::<Result<(Vec<u8>, usize)>>(READ_AHEAD);
    // Hashed buffers go back to the reading thread, so the pass allocates only a few.
    let (recycle, spare) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::scope(|scope| -> Result<()> {
        scope.spawn(move || {
            let mut pace = Pace::default();
            let mut pos = 0;
            while pos < total {
                let n = (total - pos).min(pace.size() as u64) as usize;
                let mut chunk = spare.try_recv().unwrap_or_default();
                chunk.resize(n, 0);
                let started = Instant::now();
                let unreadable = reader.bad_ranges.len();
                let result = reader.read(pos, &mut chunk);
                pace.observe(n, started.elapsed(), reader.bad_ranges.len() != unreadable);
                pos += n as u64;
                let failed = result.is_err();
                // The hashing side hung up (an error or a cancelled run), or the read failed.
                let unreadable = reader.bad_ranges.len();
                if ready.send(result.map(|()| (chunk, unreadable))).is_err() || failed {
                    break;
                }
            }
        });
        let mut done = 0;
        for chunk in queue {
            let (chunk, unreadable) = chunk?;
            progress.unreadable(unreadable);
            hash.update(&chunk);
            if let Some(quiet) = quiet.as_deref_mut() {
                quiet.feed(&chunk);
            }
            done += chunk.len() as u64;
            let _ = recycle.send(chunk); // The reader may already have finished.
            phase.set(done)?;
        }
        Ok(())
    })?;
    Ok(format!("{:x}", hash.finalize()))
}

/// Read journal history and check every journal candidate against the replayed allocation state.
/// Fast live hits are streamed first before deleted/previous entries while preserving output order.
fn journal_rows(
    recovery: &mut Recovery<'_>,
    h: &mut history::History,
    progress: &Progress,
) -> Result<Vec<Candidate>> {
    let events = std::mem::take(&mut h.events);
    let mut phase = progress.phase(
        "journal_candidates",
        "Checking journal candidates",
        events.len() as u64,
    )?;
    progress.found(events.len());
    let mut slots: Vec<Option<Candidate>> = vec![None; events.len()];
    let mut order: Vec<usize> = Vec::with_capacity(events.len());
    order.extend((0..events.len()).filter(|&i| events[i].is_live()));
    order.extend((0..events.len()).filter(|&i| !events[i].is_live()));
    let mut events: Vec<Option<history::Event>> = events.into_iter().map(Some).collect();
    for idx in order {
        if progress.should_stop() {
            break;
        }
        let event = events[idx].take().expect("index visited once");
        let cand = recovery.stream(event, &mut progress.watch(io::sink()))?;
        progress.emit_candidate(&cand);
        slots[idx] = Some(cand);
        phase.advance()?;
        if progress.should_stop() {
            break;
        }
    }
    progress.flush_candidates();
    Ok(slots.into_iter().flatten().collect())
}

/// Result of one inventory: the source digest, the candidates and what the scan covered.
struct Inventory<T> {
    digest: String,
    view: Snapshot,
    plan: T,
    resumed: bool,
}

impl Evidence {
    /// Refuse a source in use, then read its superblock. `source` and `reader` come from
    /// `Selection::open`, which narrows both to the chosen region.
    pub(crate) fn open(source: Source, mut reader: BlockReader) -> Result<Self> {
        let access = source.access()?;
        let fs = Superblock::read(&mut reader)?;
        Ok(Self {
            source,
            reader,
            fs,
            access,
        })
    }

    fn region(&self) -> Region {
        Region {
            start: self.reader.base(),
            len: self.reader.length,
        }
    }

    fn inventory<T>(
        &mut self,
        opts: &Scan,
        keep: Keep,
        progress: &Progress,
        prepare: impl Fn(
            &mut dyn Iterator<Item = &Candidate>,
            &[String],
            Option<(&history::History, &[Candidate])>,
        ) -> Result<T>,
    ) -> Result<Inventory<T>> {
        let region = self.region();
        let Self {
            source, reader, fs, ..
        } = self;
        progress.attach_reader(reader);
        progress.set_total_bytes(reader.length);
        progress.set_block_size(fs.block_size);
        let sentinel = Sentinel::new(source, reader)?;
        // Who this disk is: model and serial as the system reports them, its size and
        // sector size, and a sample of the selected bytes.
        let disk = identity::describe(
            &source.path,
            reader.source_length(),
            reader.sector_size(),
            identity::content(reader, None).ok(),
        );
        // An unfinished scan of a disk that is certainly another one ends here, before
        // the whole source is read. Its progress file is left as it is.
        if keep != Keep::Nothing
            && let Some(before) = catalog::remembered_disk(&opts.catalog)
            && identity::same_disk(&before, &disk) == Sameness::Different
        {
            return Err(Error::Invalid(format!(
                "{} holds progress of an interrupted scan of a different disk (size, sector size or sampled contents differ: it was {} bytes with {}-byte sectors). It was left untouched. Connect that disk to continue, delete the file to start over, or use another --catalog.",
                catalog::progress_path(&opts.catalog).display(),
                before.size_bytes,
                before.sector_size
            )));
        }
        // A disk that looks the same is still not continued on trust: the full hash
        // below must match the one recorded with the progress.
        // While hashing, note which blocks the free-space search need not read again.
        let mut quiet = QuietBlocks::new(fs.block_size, reader.length);
        let digest_before = digest(reader, progress, quiet.as_mut())?;
        sentinel.check(reader)?;
        let existing = opts.catalog.try_exists()?;
        let incomplete = existing && catalog::is_incomplete(&opts.catalog, &digest_before, region)?;
        if existing
            && (!incomplete || keep == Keep::Nothing)
            && !reader.impaired()
            && let Some(mut view) = catalog::load(opts, &digest_before, region)?
        {
            if incomplete {
                view.warnings.push(
                    "SCAN_IN_PROGRESS catalog was read while a scan is incomplete; more files may be discovered later.".into(),
                );
            }
            if progress.is_streaming() || progress.stop_after().is_some() {
                for row in &view.rows {
                    progress.emit_candidate(row);
                    if progress.should_stop() {
                        break;
                    }
                }
                progress.flush_candidates();
            }
            if progress.stopped_early() {
                if let Some(limit) = progress.stop_after() {
                    view.rows.retain(|c| catalog::selected(opts, c));
                    view.rows.truncate(limit);
                }
                view.warnings
                    .push("STOPPED_EARLY stopped after --stop-after limit".into());
            }
            let plan = prepare(&mut view.rows.iter(), &view.warnings, None)?;
            return Ok(Inventory {
                digest: digest_before,
                view,
                plan,
                resumed: false,
            });
        }
        // Checkpoints are kept only for a scan that will publish a new catalog, and never
        // once a sector was unreadable: such a scan is repeated from the start.
        let persist = keep != Keep::Nothing && (!existing || incomplete) && !reader.impaired();
        let (mut resume, saved) = if persist {
            source.guard_catalog(&opts.catalog)?;
            let (resume, saved) = Resume::open(&opts.catalog, &digest_before, region, &disk)?;
            (Some(resume), saved)
        } else {
            (None, catalog::Saved::default())
        };
        let resumed = saved.journal_rows.is_some();
        let mut h = history::read_with_names(reader, fs, true, Effort::Full, progress)?;
        sentinel.check(reader)?;
        let mut r = Recovery::new(reader, fs, &h.journal)?;
        let mut rows = match saved.journal_rows {
            // The source bytes are the same, so the earlier journal results still hold.
            Some(rows) => {
                h.events.clear();
                for row in &rows {
                    progress.emit_candidate(row);
                    if progress.should_stop() {
                        break;
                    }
                }
                progress.flush_candidates();
                rows
            }
            None => {
                let rows = journal_rows(&mut r, &mut h, progress)?;
                if let Some(resume) = &mut resume
                    && !r.has_read_errors()
                    && !progress.stopped_early()
                {
                    resume.journal_done(&rows)?;
                }
                rows
            }
        };
        sentinel.verify(|out| r.raw_read(1024, out))?;
        let state = saved
            .state
            .map(|text| serde_json::from_str::<SweepState>(&text))
            .transpose()?;
        // Limits not named on the command line follow the interrupted scan.
        let limits = opts.limits(state.as_ref().map(|state| state.limits));
        if let Some(state) = &state
            && state.limits != limits
        {
            return Err(Error::Invalid(format!(
                "{} holds progress of a scan started with --max-inferred-files {} --max-inferred-bytes {}. Run with the same limits to continue it, or delete that file to start over.",
                catalog::progress_path(&opts.catalog).display(),
                state.limits.files,
                state.limits.bytes
            )));
        }
        if state.as_ref().map_or(0, |s| s.inferred) != saved.inferred.len() {
            return Err(Error::Invalid(format!(
                "{} is inconsistent. Delete it to start the scan over.",
                catalog::progress_path(&opts.catalog).display()
            )));
        }
        for row in &saved.inferred {
            if progress.should_stop() {
                break;
            }
            progress.emit_candidate(row);
        }
        rows.extend(saved.inferred);
        progress.found(rows.len());
        progress.flush_candidates();
        // Open incremental WAL writer only for live persistent scans (not Keep::StopAfter tests).
        let mut wal_writer = if persist && keep == Keep::Progress {
            let mut w = catalog::IncrementalWriter::open(
                &opts.catalog,
                &digest_before,
                fs.needs_recovery,
                region,
                limits,
            )?;
            for row in &rows {
                w.push(row)?;
            }
            w.flush()?;
            Some(w)
        } else {
            None
        };
        let mut wal_written = rows.len();
        let mut last = Instant::now();
        let mut groups_done = 0;
        #[cfg(test)]
        let mut boundaries = 0u64;
        let mut stopped = None;
        let mut at_boundary = |r: &mut Recovery<'_>, boundary: &Boundary<'_>| -> Result<()> {
            groups_done = boundary.groups_done;
            progress.flush_candidates();
            if let Some(w) = &mut wal_writer
                && !r.has_read_errors()
                && boundary.rows.len() > wal_written
            {
                for row in &boundary.rows[wal_written..] {
                    w.push(row)?;
                }
                wal_written = boundary.rows.len();
            }
            let every_group = keep != Keep::Progress;
            if !every_group && last.elapsed() < Duration::from_secs(CHECKPOINT_SECONDS) {
                return Ok(());
            }
            last = Instant::now();
            sentinel.verify(|out| r.raw_read(1024, out))?;
            if let Some(w) = &mut wal_writer
                && !r.has_read_errors()
            {
                w.flush()?;
            }
            if let Some(resume) = &mut resume
                && !r.has_read_errors()
            {
                resume.checkpoint(
                    &serde_json::to_string(&boundary.state())?,
                    boundary
                        .rows
                        .get(boundary.journal_rows..)
                        .unwrap_or_default(),
                    boundary.groups_done,
                    boundary.groups_total,
                )?;
            }
            #[cfg(test)]
            if let Keep::StopAfter(limit) = keep {
                boundaries += 1;
                if boundaries >= limit {
                    return Err(Error::Invalid("interrupted by the test".into()));
                }
            }
            Ok(())
        };
        // A failed check or checkpoint ends the scan. It is not an inference limit.
        let mut hook = |r: &mut Recovery<'_>, boundary: &Boundary<'_>| -> Result<()> {
            at_boundary(r, boundary).map_err(|e| {
                stopped = Some(e);
                Error::Invalid("scan stopped at a block group boundary".into())
            })
        };
        // A damaged descriptor can point across groups (flex_bg). Stop inference
        // when we cannot exclude all metadata, retaining already collected evidence.
        let found = if progress.should_stop() {
            Ok(Vec::new())
        } else {
            r.discover(
                &h.journal,
                &mut rows,
                &mut h.clues,
                progress,
                Earlier {
                    resume: state,
                    quiet: quiet.as_ref(),
                    limits,
                },
                &mut hook,
            )
        };
        progress.flush_candidates();
        if let Some(e) = stopped {
            return Err(e);
        }
        let stopped_early = progress.stopped_early();
        let warnings = if stopped_early {
            vec![
                "Inference incomplete: stopped early at --stop-after limit".into(),
                "STOPPED_EARLY stopped after --stop-after limit".into(),
            ]
        } else {
            match found {
                Ok(warnings) => {
                    groups_done = fs.groups;
                    warnings
                }
                Err(Error::Invalid(reason)) => vec![format!("Inference incomplete: {reason}")],
                Err(e) => return Err(e),
            }
        };
        progress.found(rows.len());
        h.journal.warnings.extend(warnings);
        r.infer_names(&mut h.clues, &mut rows)?;
        if !stopped_early && digest(reader, progress, None)? != digest_before {
            if let Some(w) = wal_writer.take() {
                w.abort_remove();
            }
            return Err(Error::Invalid("source changed during scan".into()));
        }
        sentinel.check(reader)?;
        mark_read_errors(reader, &mut h, &mut rows);
        let plan = prepare(
            &mut rows.iter().filter(|c| catalog::selected(opts, c)),
            &h.journal.warnings,
            (!existing || incomplete).then_some((&h, rows.as_slice())),
        )?;
        source.guard_catalog(&opts.catalog)?;
        if let Some(w) = wal_writer.take() {
            let coverage = Coverage {
                groups_total: fs.groups,
                groups_done,
                resumed,
                limits,
            };
            if reader.impaired() {
                w.abort_remove();
            } else {
                w.finalize(
                    &digest_before,
                    fs.needs_recovery,
                    &h,
                    &rows,
                    region,
                    coverage,
                )?;
                if let Some(resume) = resume {
                    resume.finish()?;
                }
            }
        } else if (!existing || incomplete) && keep != Keep::Nothing {
            let coverage = Coverage {
                groups_total: fs.groups,
                groups_done,
                resumed,
                limits,
            };
            let published = catalog::save(
                &opts.catalog,
                &digest_before,
                fs.needs_recovery,
                &h,
                &rows,
                region,
                coverage,
            )?;
            if let Some(resume) = resume {
                resume.finish()?;
            }
            if !published
                && !reader.impaired()
                && let Some(view) = catalog::load(opts, &digest_before, region)?
            {
                let plan = prepare(&mut view.rows.iter(), &view.warnings, None)?;
                return Ok(Inventory {
                    digest: digest_before,
                    view,
                    plan,
                    resumed,
                });
            }
        }
        rows.retain(|c| catalog::selected(opts, c));
        if stopped_early && let Some(limit) = progress.stop_after() {
            rows.truncate(limit);
        }
        Ok(Inventory {
            digest: digest_before,
            view: Snapshot {
                rows,
                dirty: fs.needs_recovery,
                replayed: h.replayed_blocks as i64,
                warnings: h.journal.warnings,
                limits,
            },
            plan,
            resumed,
        })
    }
}

fn mark_read_errors(reader: &BlockReader, h: &mut history::History, rows: &mut [Candidate]) {
    if reader.impaired() {
        if !reader.bad_ranges.is_empty() {
            h.journal.note_read_error();
        }
        for row in rows {
            row.event.mark_read_error();
        }
    }
}

/// Counts for one kind of journal candidate in a quick estimate.
#[derive(serde::Serialize, Default)]
struct KindSummary {
    count: usize,
    named: usize,
    total_bytes: u64,
    suspected_damage_count: usize,
    suspected_damage_ratio: Option<f64>,
    by_status: BTreeMap<String, usize>,
}

impl KindSummary {
    fn of<'a>(rows: impl Iterator<Item = &'a Candidate>) -> Result<Self> {
        let mut summary = Self::default();
        for c in rows {
            summary.count += 1;
            summary.named += usize::from(!c.event.name_evidence.is_empty());
            summary.total_bytes = summary
                .total_bytes
                .checked_add(c.event.size)
                .ok_or_else(|| Error::Invalid("sum of candidate sizes exceeds u64".into()))?;
            summary.suspected_damage_count += usize::from(suspected_damage(c));
            *summary.by_status.entry(c.event.status.clone()).or_default() += 1;
        }
        summary.suspected_damage_ratio = (summary.count > 0)
            .then(|| summary.suspected_damage_count as f64 / summary.count as f64);
        Ok(summary)
    }
}

fn suspected_damage(c: &Candidate) -> bool {
    matches!(c.event.status.as_str(), "PARTIAL" | "TRIMMED_SUSPECT") || !c.damaged_ranges.is_empty()
}

/// The --partition, --offset and --length arguments that select the same bytes again.
fn selection(opts: &Scan) -> String {
    opts.region
        .args()
        .iter()
        .map(|arg| format!(" {arg}"))
        .collect()
}

/// Codes for what a full scan left unread, taken from its inference warnings.
fn not_examined(warnings: &[String]) -> Vec<String> {
    let mut codes: Vec<String> = warnings
        .iter()
        .filter_map(|w| w.strip_prefix("Inference incomplete: "))
        .map(|reason| {
            match reason {
                "free-space scan range limit" => "free_space_beyond_range_limit",
                "candidate count limit" => "free_space_after_candidate_limit",
                "format read limit" => "free_space_after_read_limit",
                "time limit" => "free_space_after_time_limit",
                "inferred output size limit" => "candidates_over_output_limit",
                "metadata group limit" => "free_space_metadata_group_limit",
                _ => "free_space_search_incomplete",
            }
            .to_string()
        })
        .collect();
    codes.sort();
    codes.dedup();
    codes
}

/// Say in the warnings of a scan or dump that the geometry came from a backup
/// superblock, so that the manifest and the log carry it as well as the inspection.
fn note_backup(view: &mut Snapshot, fs: &Superblock) {
    if fs.superblock_source != "primary"
        && !view
            .warnings
            .iter()
            .any(|w| w.starts_with("BACKUP_SUPERBLOCK"))
    {
        view.warnings.push(format!(
            "BACKUP_SUPERBLOCK the primary superblock is damaged; geometry was read from the {}",
            fs.superblock_source
        ));
    }
}

fn metadata_view(dirty: bool) -> &'static str {
    if dirty { "after_replay" } else { "clean" }
}

/// What a quick scan leaves unread. A full scan covers all of these.
const QUICK_NOT_EXAMINED: [&str; 3] = ["source_hash", "orphan_map", "free_block_sweep"];
/// What a targeted `--only` scan leaves unread.
pub(crate) const TARGETED_NOT_EXAMINED: [&str; 3] =
    ["source_hash", "orphan_map", "free_block_sweep"];
/// Honest warning emitted when `--only` matches zero live or deleted files.
pub(crate) const TARGETED_NO_MATCH: &str = "TARGETED_NO_MATCH no live or deleted file matched --only. Unnamed carved data in free space is not searched by --only; run a full scan with --full to search free space.";

/// Check whether `TARGETED_NO_MATCH` should be appended for an empty targeted result.
pub(crate) fn push_no_match(rows: &[Candidate], warnings: &mut Vec<String>) {
    if rows.is_empty() && !warnings.iter().any(|w| w.starts_with("TARGETED_NO_MATCH")) {
        warnings.push(TARGETED_NO_MATCH.into());
    }
}

/// Format a file row tag for CLI text output (`[LIVE]`, `[DELETED]`, `[PREV_VERSION]`).
pub(crate) fn kind_tag(kind: &str) -> &'static str {
    match kind {
        "LIVE" => "[LIVE]",
        "PREV_VERSION" => "[PREV_VERSION]",
        _ => "[DELETED]",
    }
}

/// Count live, deleted, and previous-version entries separately.
pub(crate) fn split_kinds(rows: &[Candidate]) -> (usize, usize, usize) {
    let mut live = 0usize;
    let mut deleted = 0usize;
    let mut prev = 0usize;
    for c in rows {
        match c.event.kind.as_str() {
            "LIVE" => live += 1,
            "PREV_VERSION" => prev += 1,
            _ => deleted += 1,
        }
    }
    (live, deleted, prev)
}

/// Read metadata and JBD2 journal matching `--only`, skipping whole-source hashing and carving.
pub(crate) fn targeted_evidence(
    source: Source,
    reader: BlockReader,
    only: &[String],
    progress: &Progress,
) -> Result<Quick> {
    let mut input = Evidence::open(source, reader)?;
    progress.attach_reader(&mut input.reader);
    progress.set_block_size(input.fs.block_size);
    let Evidence {
        source, reader, fs, ..
    } = &mut input;
    let sentinel = Sentinel::new(source, reader)?;
    let mut history = history::read_targeted(reader, fs, only, progress)?;
    sentinel.check(reader)?;
    let mut recovery = Recovery::new(reader, fs, &history.journal)?;
    let mut rows = journal_rows(&mut recovery, &mut history, progress)?;
    sentinel.check(reader)?;
    mark_read_errors(reader, &mut history, &mut rows);
    history.journal.warnings.extend(source.warnings());
    Ok(Quick {
        input,
        history,
        rows,
    })
}

/// Fast targeted `scan --only` / `filter --only` across all 5 filesystem families.
/// Never computes a full-disk SHA-256 hash, never sweeps free space, and never requires a catalog.
pub(crate) fn targeted_scan(opts: Scan, output: crate::agent::Output, list: bool) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(&opts)?;
    let (source, reader) = opts.region.open(&opts.source)?;
    if crate::fs_fat::app::is_fat(&reader) {
        return crate::fs_fat::app::targeted_scan(&opts, output, list, (source, reader));
    }
    if crate::fs_mac::app::is_mac(&reader) {
        return crate::fs_mac::app::targeted_scan(&opts, output, list, (source, reader));
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        return crate::fs_ntfs::app::targeted_scan(&opts, output, list, (source, reader));
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        return crate::fs_xfs::app::targeted_scan(&opts, output, list, (source, reader));
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        return crate::fs_btrfs::app::targeted_scan(&opts, output, list, (source, reader));
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        return crate::fs_f2fs::app::targeted_scan(&opts, output, list, (source, reader));
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            return crate::fs_squashfs::app::targeted_scan(&opts, output, list, (source, reader));
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            return crate::fs_iso::app::targeted_scan(k, &opts, output, list, (source, reader));
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            return crate::fs_zfs::app::targeted_scan(&opts, output, list, (source, reader));
        }
    }
    let progress = scan_progress(&opts, output);
    let quick = targeted_evidence(source, reader, &opts.only, &progress)?;
    let (mut input, mut history, mut rows) = (quick.input, quick.history, quick.rows);
    rows.retain(|c| catalog::selected(&opts, c));
    crate::forensics::apply_post_selectors(&opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(&opts) || crate::forensics::needs_yara_filter(&opts) {
        let mut recovery = Recovery::new(&mut input.reader, &input.fs, &history.journal)?;
        crate::forensics::apply_content_selectors(&opts, &selectors, &mut rows, &mut recovery)?;
    }
    push_no_match(&rows, &mut history.journal.warnings);
    report_targeted(
        &opts,
        output,
        list,
        "ext",
        input.fs.needs_recovery,
        history.replayed_blocks,
        input.access.as_str(),
        input.source.state(),
        &input.fs.superblock_source,
        &["live_metadata", "journal"],
        rows,
        history.journal.warnings,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn report_targeted(
    opts: &Scan,
    output: crate::agent::Output,
    list: bool,
    filesystem: &str,
    dirty: bool,
    replayed_blocks: usize,
    source_access: &str,
    source_state: serde_json::Value,
    superblock_source: &str,
    examined: &[&str],
    mut rows: Vec<Candidate>,
    warnings: Vec<String>,
) -> Result<()> {
    rows.sort_by(|a, b| {
        (a.event.kind != "LIVE", &a.event.path, &a.content_sha256).cmp(&(
            b.event.kind != "LIVE",
            &b.event.path,
            &b.content_sha256,
        ))
    });
    let stopped_early = output.stop_after.is_some_and(|n| {
        if rows.len() >= n {
            rows.truncate(n);
            true
        } else {
            false
        }
    });
    let (live, deleted, prev) = split_kinds(&rows);
    let verified = rows.iter().filter(|c| c.event.status == "VERIFIED").count();
    let partial = rows.iter().filter(|c| c.event.status == "PARTIAL").count();
    let view = metadata_view(dirty);
    let mut coverage = json!({
        "scan_kind": "targeted",
        "only": opts.only,
        "filesystem": filesystem,
        "examined": examined,
        "not_examined": TARGETED_NOT_EXAMINED,
        "complete": false,
        "resumed": false,
        "source_access": source_access,
        "source_state": source_state,
        "superblock_source": superblock_source,
    });
    if stopped_early || output.stop_after.is_some() {
        coverage["stopped_early"] = json!(stopped_early);
    }
    if list {
        let mut report = json!({
            "metadata_view": view,
            "candidates": rows.len(),
            "live_files": live,
            "deleted_files": deleted,
            "previous_versions": prev,
            "files": rows,
            "warnings": warnings,
            "source_sha256": serde_json::Value::Null,
        });
        merge(&mut report, coverage);
        return output.report(&report);
    }
    if opts.json || output.agent || output.stream {
        let mut report = json!({
            "metadata_view": view,
            "source_sha256": serde_json::Value::Null,
            "candidates": rows.len(),
            "live_files": live,
            "deleted_files": deleted,
            "previous_versions": prev,
            "verified": verified,
            "partial": partial,
            "inferred_from_free_space": 0,
            "needs_recovery": dirty,
            "replayed_blocks": replayed_blocks,
            "files": rows,
            "warnings": warnings,
        });
        merge(&mut report, coverage);
        return output.report(&report);
    }
    for w in &warnings {
        output.warning(w)?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Targeted scan ({filesystem}, {view}): {} candidates (live: {live}, deleted: {deleted}, previous: {prev}). Not examined: {}.",
        rows.len(),
        TARGETED_NOT_EXAMINED.join(", ")
    )?;
    for c in &rows {
        writeln!(
            out,
            "{}  {}  {} bytes  {}",
            kind_tag(&c.event.kind),
            c.event.status,
            c.event.size,
            c.event.path
        )?;
    }
    Ok(())
}

pub(crate) struct Quick {
    pub(crate) input: Evidence,
    pub(crate) history: history::History,
    pub(crate) rows: Vec<Candidate>,
}

/// Read the journal and its candidates from an accepted source, checking between the read
/// phases and at the end that the source did not change. Fails without results if it did.
pub(crate) fn quick_evidence(
    source: Source,
    reader: BlockReader,
    progress: &Progress,
) -> Result<Quick> {
    let mut input = Evidence::open(source, reader)?;
    progress.attach_reader(&mut input.reader);
    progress.set_block_size(input.fs.block_size);
    let Evidence {
        source, reader, fs, ..
    } = &mut input;
    let sentinel = Sentinel::new(source, reader)?;
    let mut history = history::read_with_names(reader, fs, false, Effort::Quick, progress)?;
    sentinel.check(reader)?;
    let mut recovery = Recovery::new(reader, fs, &history.journal)?;
    let mut rows = journal_rows(&mut recovery, &mut history, progress)?;
    sentinel.check(reader)?;
    mark_read_errors(reader, &mut history, &mut rows);
    history.journal.warnings.extend(source.warnings());
    Ok(Quick {
        input,
        history,
        rows,
    })
}

/// Estimate recovery from journal events and their mapped bytes, without accessing a catalog.
/// Reads the journal, the replayed metadata it refers to and the candidates' data blocks.
pub(crate) fn quick_scan(opts: Scan, output: crate::agent::Output) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(&opts)?;
    let (source, reader) = opts.region.open(&opts.source)?;
    if crate::fs_fat::app::is_fat(&reader) {
        return crate::fs_fat::app::quick_scan(&opts, output, (source, reader));
    }
    if crate::fs_mac::app::is_mac(&reader) {
        return crate::fs_mac::app::quick_scan(&opts, output, (source, reader));
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        return crate::fs_ntfs::app::quick_scan(&opts, output, (source, reader));
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        return crate::fs_xfs::app::quick_scan(&opts, output, (source, reader));
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        return crate::fs_btrfs::app::quick_scan(&opts, output, (source, reader));
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        return crate::fs_f2fs::app::quick_scan(&opts, output, (source, reader));
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            return crate::fs_squashfs::app::quick_scan(&opts, output, (source, reader));
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            return crate::fs_iso::app::quick_scan(k, &opts, output, (source, reader));
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            return crate::fs_zfs::app::quick_scan(&opts, output, (source, reader));
        }
    }
    let progress = scan_progress(&opts, output);
    let quick = quick_evidence(source, reader, &progress)?;
    let (mut input, history, mut rows) = (quick.input, quick.history, quick.rows);
    rows.retain(|c| catalog::selected(&opts, c));
    crate::forensics::apply_post_selectors(&opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(&opts) || crate::forensics::needs_yara_filter(&opts) {
        let mut recovery = Recovery::new(&mut input.reader, &input.fs, &history.journal)?;
        crate::forensics::apply_content_selectors(&opts, &selectors, &mut rows, &mut recovery)?;
    }
    let stopped_early =
        progress.stopped_early() || output.stop_after.is_some_and(|n| rows.len() >= n);
    if let Some(n) = output.stop_after {
        rows.truncate(n);
    }
    rows.sort_by(|a, b| {
        b.event
            .size
            .cmp(&a.event.size)
            .then_with(|| a.event.path.cmp(&b.event.path))
    });
    let all = KindSummary::of(rows.iter())?;
    let live = KindSummary::of(rows.iter().filter(|c| c.event.kind == "LIVE"))?;
    // A living file can leave earlier block maps in the journal. Those are not deletions.
    let deleted = KindSummary::of(rows.iter().filter(|c| c.event.kind == "DELETED"))?;
    let previous = KindSummary::of(rows.iter().filter(|c| c.event.kind == "PREV_VERSION"))?;
    let latest = rows
        .iter()
        .filter(|c| c.event.kind == "DELETED")
        .filter_map(|c| c.event.deleted_at.map(u64::from).or(c.event.commit_time))
        .max();
    let conclusion = if deleted.count > 0 {
        "DELETED_FILES_IN_JOURNAL"
    } else {
        "NO_DELETED_FILES_IN_JOURNAL"
    };
    let advice = "A quick scan reads only live metadata and the journal. Files whose journal records were overwritten can remain in free space. Run a full scan before concluding that nothing is recoverable.";
    let full_scan = format!(
        "necrofs scan --full --source {}{} --catalog {}",
        crate::agent::quoted(&opts.source.to_string_lossy()),
        selection(&opts),
        crate::agent::quoted(&opts.catalog.to_string_lossy())
    );
    let view = metadata_view(input.fs.needs_recovery);
    if opts.json || output.agent || output.stream {
        let largest: Vec<_> = rows
            .iter()
            .take(5)
            .map(|c| json!({"path":c.event.path, "size_bytes":c.event.size, "status":c.event.status, "kind":c.event.kind, "engine":c.event.evidence.engine}))
            .collect();
        let mut report = json!({
            "scan_kind":"quick", "estimate":true, "examined":["live_metadata","journal"],
            "not_examined":QUICK_NOT_EXAMINED, "skipped":QUICK_NOT_EXAMINED,
            "conclusion":conclusion, "advice":advice,
            "next_actions":[{"why":"Search free space and build the catalog.","command":full_scan}],
            "metadata_view":view,
            "source_access":input.access.as_str(), "source_state":input.source.state(),
            "superblock_source":input.fs.superblock_source,
            "needs_recovery":input.fs.needs_recovery, "replayed_blocks":history.replayed_blocks,
            "candidates":all.count, "named":all.named, "total_bytes":all.total_bytes,
            "live_files":live, "deleted_files":deleted, "previous_versions":previous,
            "latest_deleted_at":latest, "largest_files":largest,
            "suspected_damage_count":all.suspected_damage_count,
            "suspected_damage_ratio":all.suspected_damage_ratio,
            "warnings":history.journal.warnings
        });
        if stopped_early || output.stop_after.is_some() {
            report["stopped_early"] = json!(stopped_early);
        }
        return output.report(&report);
    }
    for w in history.journal.warnings {
        output.warning(&w)?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Quick scan: live metadata and journal ({view}). Not examined: {}. (live: {}, deleted: {}, previous: {})",
        QUICK_NOT_EXAMINED.join(", "),
        live.count,
        deleted.count,
        previous.count
    )?;
    let line = |out: &mut io::StdoutLock<'_>, label: &str, k: &KindSummary| -> Result<()> {
        let statuses = k
            .by_status
            .iter()
            .map(|(status, n)| format!("{n} {status}"))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "{label}: {} ({} with recorded names, {} bytes{}{statuses})",
            k.count,
            k.named,
            k.total_bytes,
            if statuses.is_empty() { "" } else { "; " }
        )?;
        Ok(())
    };
    line(&mut out, "Live files", &live)?;
    line(&mut out, "Deleted files", &deleted)?;
    line(&mut out, "Previous versions of existing files", &previous)?;
    writeln!(
        out,
        "Latest deletion (Unix seconds): {}",
        latest.map_or_else(|| "unknown".into(), |t| t.to_string())
    )?;
    let ratio = deleted
        .suspected_damage_ratio
        .map_or_else(|| "n/a".into(), |r| format!("{:.1}%", 100.0 * r));
    writeln!(
        out,
        "Suspected damage among deleted files: {}/{} ({ratio})",
        deleted.suspected_damage_count, deleted.count
    )?;
    if !rows.is_empty() {
        writeln!(out, "Largest candidates (up to five):")?;
    }
    for c in rows.iter().take(5) {
        writeln!(
            out,
            "{}  {} bytes  {}  {}",
            kind_tag(&c.event.kind),
            c.event.size,
            c.event.status,
            c.event.path
        )?;
    }
    if deleted.count == 0 {
        writeln!(out, "No deleted files were found in the journal.")?;
    }
    writeln!(out, "{advice}\nNext: {full_scan}")?;
    Ok(())
}

/// A finished full scan: what was found, how far it looked and what `note` kept of the history.
pub(crate) struct Full<T> {
    pub(crate) input: Evidence,
    pub(crate) digest: String,
    pub(crate) view: Snapshot,
    pub(crate) note: T,
    pub(crate) resumed: bool,
    pub(crate) limits_reached: Vec<catalog::ReachedLimit>,
}

/// Build, continue or reopen a source-bound catalog. With `list` nothing is written.
/// `note` sees the history of a scan that was run now, and None for a reopened catalog.
pub(crate) fn full_inventory<T>(
    opts: &Scan,
    list: bool,
    progress: &Progress,
    note: impl Fn(Option<&history::History>) -> T,
) -> Result<Full<T>> {
    let (source, reader) = opts.region.open(&opts.source)?;
    source.guard_catalog(&opts.catalog)?;
    let mut input = Evidence::open(source, reader)?;
    let keep = if list { Keep::Nothing } else { Keep::Progress };
    let found = input.inventory(opts, keep, progress, |_, _, pending| {
        Ok(note(pending.map(|(h, _)| h)))
    })?;
    let mut view = found.view;
    view.warnings.extend(input.source.warnings());
    note_backup(&mut view, &input.fs);
    let limits_reached = view.announce_limits();
    Ok(Full {
        input,
        digest: found.digest,
        view,
        note: found.plan,
        resumed: found.resumed,
        limits_reached,
    })
}

/// Build or reopen a source-bound catalog and summarize the selected candidates.
/// A new catalog is built by a full scan that continues from its last checkpoint if interrupted.
pub(crate) fn scan(opts: Scan, output: crate::agent::Output, list: bool) -> Result<()> {
    if opts.is_targeted() {
        return targeted_scan(opts, output, list);
    }
    let selectors = crate::forensics::validate_scan_options(&opts)?;
    let (source, reader) = opts.region.open(&opts.source)?;
    if crate::fs_fat::app::is_fat(&reader) {
        return crate::fs_fat::app::scan(&opts, output, list, (source, reader));
    }
    if crate::fs_mac::app::is_mac(&reader) {
        return crate::fs_mac::app::scan(&opts, output, list, (source, reader));
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        return crate::fs_ntfs::app::scan(&opts, output, list, (source, reader));
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        return crate::fs_xfs::app::scan(&opts, output, list, (source, reader));
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        return crate::fs_btrfs::app::scan(&opts, output, list, (source, reader));
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        return crate::fs_f2fs::app::scan(&opts, output, list, (source, reader));
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            return crate::fs_squashfs::app::scan(&opts, output, list, (source, reader));
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            return crate::fs_iso::app::scan(k, &opts, output, list, (source, reader));
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            return crate::fs_zfs::app::scan(&opts, output, list, (source, reader));
        }
    }
    drop((source, reader));
    let progress = scan_progress(&opts, output);
    let found = full_inventory(&opts, list, &progress, |_| ())?;
    let (mut input, digest, mut view) = (found.input, found.digest, found.view);
    crate::forensics::apply_post_selectors(&opts, &selectors, &mut view.rows);
    if crate::forensics::needs_content_scan(&opts) || crate::forensics::needs_yara_filter(&opts) {
        let mut recovery = Recovery::for_dump(&mut input.reader, &input.fs, &progress)?;
        crate::forensics::apply_content_selectors(
            &opts,
            &selectors,
            &mut view.rows,
            &mut recovery,
        )?;
    }
    let stopped_early =
        progress.stopped_early() || output.stop_after.is_some_and(|n| view.rows.len() >= n);
    if let Some(n) = output.stop_after {
        view.rows.truncate(n);
    }
    let limits_reached = found.limits_reached;
    let metadata_view = metadata_view(view.dirty);
    let count = |status: &str| {
        view.rows
            .iter()
            .filter(|c| c.event.status == status)
            .count()
    };
    let (live_count, _, _) = split_kinds(&view.rows);
    let verified = count("VERIFIED");
    let skipped = not_examined(&view.warnings);
    let mut coverage = json!({"scan_kind":"full","examined":["source_hash","journal","orphan_map","free_block_sweep"],
        "not_examined":skipped,"complete":skipped.is_empty() && !stopped_early,"resumed":found.resumed,
        "limits":view.limits,"limits_reached":limits_reached,
        "source_access":input.access.as_str(),"source_state":input.source.state(),
        "superblock_source":input.fs.superblock_source});
    if stopped_early || output.stop_after.is_some() {
        coverage["stopped_early"] = json!(stopped_early);
    }
    if list {
        view.rows.sort_by(|a, b| {
            (
                a.event.ino,
                a.event.generation,
                &a.event.path,
                &a.content_sha256,
            )
                .cmp(&(
                    b.event.ino,
                    b.event.generation,
                    &b.event.path,
                    &b.content_sha256,
                ))
        });
        let mut report = json!({"metadata_view":metadata_view,"live_files":live_count,"deleted_files":view.rows.iter().filter(|c| c.event.kind == "DELETED").count(),"previous_versions":view.rows.iter().filter(|c| c.event.kind == "PREV_VERSION").count(),"files":view.rows,"warnings":view.warnings,"source_sha256":digest});
        merge(&mut report, coverage);
        return output.report(&report);
    }
    if opts.json || output.agent || output.stream {
        let kind = |kind: &str| {
            view.rows
                .iter()
                .filter(|c| c.event.kind == kind)
                .filter(|c| c.event.evidence.engine == history::Engine::Journal)
                .count()
        };
        let mut report = json!({"metadata_view":metadata_view,"source_sha256":digest,"candidates":view.rows.len(),
            "verified":verified,"partial":count("PARTIAL"),
            "live_files":live_count,
            "deleted_files":kind("DELETED"),"previous_versions":kind("PREV_VERSION"),
            "inferred_from_free_space":view.rows.iter().filter(|c| !matches!(c.event.evidence.engine, history::Engine::Journal | history::Engine::Live)).count(),
            "needs_recovery":view.dirty,"replayed_blocks":view.replayed,"warnings":view.warnings});
        merge(&mut report, coverage);
        crate::forensics::attach_yara_summary(&opts, &mut report, &view.rows);
        output.report(&report)
    } else {
        for w in &view.warnings {
            eprintln!("Warning: {w}")
        }
        let view_label = if view.dirty {
            "journal overlaid in memory"
        } else {
            "clean filesystem"
        };
        let (_, deleted_all, _) = split_kinds(&view.rows);
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Full scan ({view_label}{}): {} candidates (live: {live_count}, deleted: {deleted_all}), {} verified in {}",
            if found.resumed { ", continued" } else { "" },
            view.rows.len(),
            verified,
            opts.catalog.display()
        )?;
        if !skipped.is_empty() {
            writeln!(out, "Not examined: {}", skipped.join(", "))?;
        }
        // Said again on its own lines: a reached limit means files may be missing.
        for limit in &limits_reached {
            writeln!(
                out,
                "\n*** LIMIT REACHED: {} ({} {}). ***\n*** More deleted files may exist. Scan again with a higher {} and another --catalog. ***",
                limit.effect, limit.option, limit.value, limit.option
            )?;
        }
        Ok(())
    }
}

fn merge(report: &mut serde_json::Value, extra: serde_json::Value) {
    if let (Some(report), serde_json::Value::Object(extra)) = (report.as_object_mut(), extra) {
        report.extend(extra);
    }
}

/// Identity of one inventory row. Inferred rows lack an inode, so blocks and content take part.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Pick {
    ino: Option<u32>,
    generation: Option<u32>,
    path: String,
    block: Option<u64>,
    content_sha256: String,
}

impl Pick {
    pub(crate) fn of(c: &Candidate) -> Self {
        Self {
            ino: c.event.ino,
            generation: c.event.generation,
            path: c.event.path.clone(),
            block: c.event.runs.first().map(|r| r.physical),
            content_sha256: c.content_sha256.clone(),
        }
    }
}

/// A published dump and the manifest that describes every file in it.
pub(crate) struct Exported {
    pub(crate) target: PathBuf,
    pub(crate) manifest: serde_json::Value,
    pub(crate) files: usize,
    limits_reached: Vec<catalog::ReachedLimit>,
}

/// Recover the selected candidates and print the plan, manifest or summary.
pub(crate) fn dump(opts: Dump, output: crate::agent::Output) -> Result<()> {
    let progress = Progress::new(output.agent);
    let done = export_files(&opts, None, &progress, |plan| {
        if opts.scan.json || output.agent {
            output.report(plan)
        } else {
            writeln!(
                io::stdout().lock(),
                "{} files, {} estimated bytes, target {} ({} bytes)",
                plan.files,
                plan.required_bytes,
                plan.target.display(),
                plan.size_bytes
            )?;
            Ok(())
        }
    })?;
    let Some(done) = done else {
        return Ok(());
    };
    if opts.scan.json || output.agent {
        output.report(&done.manifest)
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{} candidates written to {}",
            done.files,
            done.target.display()
        )?;
        for limit in &done.limits_reached {
            writeln!(
                out,
                "\n*** LIMIT REACHED: {} ({} {}). ***\n*** More deleted files may exist than were written. Scan again with a higher {} and another --catalog. ***",
                limit.effect, limit.option, limit.value, limit.option
            )?;
        }
        Ok(())
    }
}

/// Stage a complete dump privately and publish only after checking all output and source bytes.
/// `picked` narrows the selection to exact rows and fails if one is missing. A dry run only calls `planned`.
pub(crate) fn export_files(
    opts: &Dump,
    picked: Option<&BTreeSet<Pick>>,
    progress: &Progress,
    planned: impl FnOnce(&export::Plan<'_>) -> Result<()>,
) -> Result<Option<Exported>> {
    let wanted = |c: &Candidate| picked.is_none_or(|p| p.contains(&Pick::of(c)));
    let selectors = crate::forensics::validate_scan_options(&opts.scan)?;
    let disk = opts.target_kind != TargetKind::Directory;
    let (source, reader) = opts.scan.region.open(&opts.scan.source)?;
    if !opts.scan.is_targeted() {
        source.guard_catalog(&opts.scan.catalog)?;
    }
    let destination = Destination::check(opts, &source)?;
    if crate::fs_fat::app::is_fat(&reader) {
        return crate::fs_fat::app::export(
            opts,
            picked,
            progress,
            planned,
            (source, reader),
            destination,
        );
    }
    if crate::fs_mac::app::is_mac(&reader) {
        return crate::fs_mac::app::export(
            opts,
            picked,
            progress,
            planned,
            (source, reader),
            destination,
        );
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        return crate::fs_ntfs::app::export(
            opts,
            picked,
            progress,
            planned,
            (source, reader),
            destination,
        );
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        return crate::fs_xfs::app::export(
            opts,
            picked,
            progress,
            planned,
            (source, reader),
            destination,
        );
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        return crate::fs_btrfs::app::export(
            opts,
            picked,
            progress,
            planned,
            (source, reader),
            destination,
        );
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        return crate::fs_f2fs::app::export(
            opts,
            picked,
            progress,
            planned,
            (source, reader),
            destination,
        );
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            return crate::fs_squashfs::app::export(
                opts,
                picked,
                progress,
                planned,
                (source, reader),
                destination,
            );
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            return crate::fs_iso::app::export(
                k,
                opts,
                picked,
                progress,
                planned,
                (source, reader),
                destination,
            );
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            return crate::fs_zfs::app::export(
                opts,
                picked,
                progress,
                planned,
                (source, reader),
                destination,
            );
        }
    }
    if opts.scan.is_targeted() {
        let mut input = Evidence::open(source, reader)?;
        let sentinel = Sentinel::new(&input.source, &mut input.reader)?;
        let mut history =
            history::read_targeted(&mut input.reader, &input.fs, &opts.scan.only, progress)?;
        sentinel.check(&mut input.reader)?;
        let mut recovery = Recovery::new(&mut input.reader, &input.fs, &history.journal)?;
        let mut rows = journal_rows(&mut recovery, &mut history, progress)?;
        drop(recovery);
        sentinel.check(&mut input.reader)?;
        mark_read_errors(&input.reader, &mut history, &mut rows);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        if crate::forensics::needs_content_scan(&opts.scan)
            || crate::forensics::needs_yara_filter(&opts.scan)
        {
            let mut recovery = Recovery::new(&mut input.reader, &input.fs, &history.journal)?;
            crate::forensics::apply_content_selectors(
                &opts.scan,
                &selectors,
                &mut rows,
                &mut recovery,
            )?;
        }
        push_no_match(&rows, &mut history.journal.warnings);
        let plan = destination.plan(opts, &mut rows.iter(), &history.journal.warnings, 0)?;
        if opts.dry_run {
            return planned(&plan).map(|()| None);
        }
        if let Some(picked) = picked {
            let present: BTreeSet<_> = rows.iter().map(Pick::of).collect();
            if present != *picked {
                return Err(Error::Invalid(
                    "a marked file is missing from the targeted scan. Scan the source again".into(),
                ));
            }
        }
        let size_bytes = plan.size_bytes;
        let view = Snapshot {
            rows,
            replayed: history.replayed_blocks as i64,
            dirty: input.fs.needs_recovery,
            warnings: {
                let mut w = history.journal.warnings;
                w.extend(input.source.warnings());
                w
            },
            limits: opts.scan.limits(None),
        };
        let mut recovery = Recovery::for_dump(&mut input.reader, &input.fs, progress)?;
        let staged = stage(
            opts,
            &destination,
            &input.source,
            Written {
                digest: None,
                view,
                size_bytes,
                limits_reached: Vec::new(),
            },
            progress,
            &mut recovery,
        )?;
        drop(recovery);
        return publish_with_check(
            staged,
            &destination,
            &input.source,
            &mut input.reader,
            Some(&sentinel),
            progress,
        );
    }
    let mut input = Evidence::open(source, reader)?;
    let keep = if opts.dry_run {
        Keep::Nothing
    } else {
        Keep::Progress
    };
    let found = input.inventory(&opts.scan, keep, progress, |rows, warnings, pending| {
        let catalog_bytes = pending
            .map(|(h, all)| catalog::estimated_bytes(h, all))
            .transpose()?
            .unwrap_or(0);
        destination.plan(
            opts,
            &mut rows.filter(|c| wanted(c)),
            warnings,
            catalog_bytes,
        )
    })?;
    let (digest, mut view, mut plan) = (found.digest, found.view, found.plan);
    crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut view.rows);
    let mut recovery = if crate::forensics::needs_content_scan(&opts.scan) || !opts.dry_run {
        Some(Recovery::for_dump(&mut input.reader, &input.fs, progress)?)
    } else {
        None
    };
    if let Some(ref mut rec) = recovery {
        crate::forensics::apply_content_selectors(&opts.scan, &selectors, &mut view.rows, rec)?;
    }
    if crate::forensics::needs_hash_filter(&opts.scan)
        || crate::forensics::needs_content_scan(&opts.scan)
        || crate::forensics::needs_yara_filter(&opts.scan)
    {
        plan = destination.plan(
            opts,
            &mut view.rows.iter().filter(|c| wanted(c)),
            &view.warnings,
            0,
        )?;
    }
    view.warnings.extend(input.source.warnings());
    note_backup(&mut view, &input.fs);
    let limits_reached = view.announce_limits();
    if opts.dry_run {
        return planned(&plan).map(|()| None);
    }
    if let Some(picked) = picked {
        view.rows.retain(wanted);
        let present: BTreeSet<_> = view.rows.iter().map(Pick::of).collect();
        if present != *picked {
            return Err(Error::Invalid(
                "a marked file is missing from the catalog. Scan the source again".into(),
            ));
        }
    }
    if disk {
        eprintln!(
            "Writing {} files to {} in a {}-byte filesystem",
            plan.files,
            plan.target.display(),
            plan.size_bytes
        );
        // Catalogs written by earlier versions lack exact inode attributes.
        // Recover them from the same source-bound journal version.
        if view
            .rows
            .iter()
            .any(|c| c.event.ino.is_some() && c.event.attributes.is_none())
        {
            drop(recovery);
            let history = history::read(&mut input.reader, &input.fs, progress)?;
            let mut attrs: std::collections::BTreeMap<_, _> = history
                .events
                .into_iter()
                .map(|e| ((e.ino, e.generation), e.attributes))
                .collect();
            for c in &mut view.rows {
                if c.event.ino.is_some() && c.event.attributes.is_none() {
                    c.event.attributes = attrs.remove(&(c.event.ino, c.event.generation)).flatten();
                }
            }
            recovery = Some(Recovery::for_dump(&mut input.reader, &input.fs, progress)?);
        }
    }
    let size_bytes = plan.size_bytes;
    let mut recovery = recovery.expect("opened when not dry_run");
    let staged = stage(
        opts,
        &destination,
        &input.source,
        Written {
            digest: Some(digest),
            view,
            size_bytes,
            limits_reached,
        },
        progress,
        &mut recovery,
    )?;
    drop(recovery);
    publish(
        staged,
        &destination,
        &input.source,
        &mut input.reader,
        progress,
    )
}

/// Writes recovered bytes for one candidate: Ext from its block map, FAT and exFAT from
/// their cluster map. The status, damage and hash must come out as the catalog has them.
pub(crate) trait Files {
    fn stream(&mut self, event: history::Event, out: &mut dyn Write) -> Result<Candidate>;
}

impl Files for Recovery<'_> {
    fn stream(&mut self, event: history::Event, mut out: &mut dyn Write) -> Result<Candidate> {
        Recovery::stream(self, event, &mut out)
    }
}

/// What a dump writes: the selected rows of a source-bound inventory.
pub(crate) struct Written {
    /// Whole-source SHA-256 digest; `None` for targeted `--only` exports (which skip full hashing).
    pub(crate) digest: Option<String>,
    pub(crate) view: Snapshot,
    pub(crate) size_bytes: u64,
    pub(crate) limits_reached: Vec<catalog::ReachedLimit>,
}

/// A dump written into its private staging directory (or streaming archive), not yet published.
pub(crate) struct Staged {
    staging: tempfile::TempDir,
    archive_file: Option<tempfile::NamedTempFile>,
    formatter: Option<export::Formatter>,
    manifest: Vec<serde_json::Value>,
    result: serde_json::Value,
    log: Option<File>,
    file: Option<File>,
    digest: Option<String>,
    limits_reached: Vec<catalog::ReachedLimit>,
}

/// Write every selected file, the log and the manifest into a private staging directory,
/// or stream directly into a single `.tar.zst`/`.tar.gz`/`.tar` archive with `SHA256SUMS`
/// so suspected malware never touches the host filesystem.
pub(crate) fn stage(
    opts: &Dump,
    destination: &Destination,
    source: &Source,
    written: Written,
    progress: &Progress,
    recovery: &mut dyn Files,
) -> Result<Staged> {
    if let Some(archive_path) = &opts.archive {
        return stage_archive(
            opts,
            destination,
            source,
            archive_path,
            written,
            progress,
            recovery,
        );
    }
    let Written {
        digest,
        view,
        size_bytes,
        limits_reached,
    } = written;
    let disk = opts.target_kind != TargetKind::Directory;
    let parent = &destination.parent;
    let staging = crate::safety::platform::output::private_dir(parent, ".necrofs-")?;
    source.assert_not_on_source(staging.path())?;
    let mut formatter = disk
        .then(|| export::Formatter::start(destination, opts, staging.path(), size_bytes))
        .transpose()?;
    let mut manifest = Vec::new();
    let mut names = names::Mapper::for_output(opts.portable_names);
    let file_count = view.rows.len() as u64;
    let mut written = progress.phase("dump_files", "Writing recovered files", file_count)?;
    let mut checked = (!disk && !opts.no_verify_hash)
        .then(|| progress.phase("verify_files", "Verifying recovered files", file_count))
        .transpose()?;
    for c in view.rows {
        let mapped = names.path(&c, opts.no_preserve_tree)?;
        let relative = &mapped.relative;
        let path = staging.path().join(relative);
        let computed = if let Some(formatter) = &mut formatter {
            let computed = formatter.file(relative, c.event.size, |out| {
                recovery.stream(c.event.clone(), out)
            })?;
            written.advance()?;
            computed
        } else {
            write_directory_file(recovery, &c, &path, &mut written, checked.as_mut())?
        };
        if computed.content_sha256 != c.content_sha256
            || computed.event.status != c.event.status
            || computed.damaged_ranges != c.damaged_ranges
        {
            return Err(Error::Invalid(
                "dump bytes or allocation differ from catalog".into(),
            ));
        }
        let mut row = serde_json::to_value(&c)?;
        row["ok"] =
            json!(matches!(c.event.status.as_str(), "VERIFIED" | "LIVE") && !opts.no_verify_hash);
        mapped.describe(&mut row);
        manifest.push(row);
    }
    let mut log = File::create_new(staging.path().join("recovery.log"))?;
    writeln!(
        log,
        "necrofs {}\nSource SHA-256: {}\nCandidates written: {}\nMetadata blocks replayed: {}",
        env!("CARGO_PKG_VERSION"),
        digest.as_deref().unwrap_or("skipped (targeted --only)"),
        manifest.len(),
        view.replayed
    )?;
    for w in &view.warnings {
        writeln!(log, "Warning: {w}")?;
    }
    let mut result = json!({"source_sha256":digest,"warnings":view.warnings,"replayed_blocks":view.replayed,"files":manifest});
    if opts.scan.is_targeted() {
        result["scan_kind"] = json!("targeted");
        result["only"] = json!(opts.scan.only);
        result["not_examined"] = json!(TARGETED_NOT_EXAMINED);
    }
    // A reached limit means the folder may not hold everything that was recoverable.
    if !limits_reached.is_empty() {
        result["limits_reached"] = json!(limits_reached);
    }
    // Say what folder output cannot carry on this system instead of dropping it silently.
    if !disk && !crate::safety::platform::output::NOT_PRESERVED.is_empty() {
        result["not_preserved"] = json!(crate::safety::platform::output::NOT_PRESERVED);
    }
    let mut file = File::create_new(staging.path().join("manifest.json"))?;
    serde_json::to_writer_pretty(&mut file, &result)?;
    writeln!(file)?;
    Ok(Staged {
        staging,
        archive_file: None,
        formatter,
        manifest,
        result,
        log: Some(log),
        file: Some(file),
        digest,
        limits_reached,
    })
}

fn stage_archive(
    opts: &Dump,
    destination: &Destination,
    source: &Source,
    archive_path: &Path,
    written: Written,
    progress: &Progress,
    recovery: &mut dyn Files,
) -> Result<Staged> {
    use crate::forensics::archive::{
        ArchiveKind, CompressMode, HashingFileWriter, StreamEncoder, TarWriter,
    };
    let Written {
        digest,
        view,
        limits_reached,
        ..
    } = written;
    let kind = ArchiveKind::from_path(archive_path).ok_or_else(|| {
        Error::Usage(format!(
            "unsupported archive extension for {}: expected .tar.zst, .tar.gz, .tgz, .tzst, or .tar",
            archive_path.display()
        ))
    })?;
    let parent = &destination.parent;
    let staging = crate::safety::platform::output::private_dir(parent, ".necrofs-arc-")?;
    source.assert_not_on_source(staging.path())?;
    let temp = tempfile::NamedTempFile::new_in(parent)?;
    let hashing = HashingFileWriter::new(temp.as_file().try_clone()?);
    let encoder = StreamEncoder::new(hashing, CompressMode::from(kind))?;
    let mut tar = TarWriter::new(encoder);

    let mut manifest = Vec::new();
    let mut sha256sums = String::new();
    let mut names = names::Mapper::for_output(opts.portable_names);
    let file_count = view.rows.len() as u64;
    let mut phase = progress.phase("dump_archive", "Streaming files into archive", file_count)?;
    for c in view.rows {
        let mapped = names.path(&c, opts.no_preserve_tree)?;
        let rel_str = mapped.relative.to_string_lossy().replace('\\', "/");
        let mode = c
            .event
            .attributes
            .as_ref()
            .map_or(0o644, |a| u32::from(a.mode & 0o7777));
        let uid = c.event.uid.unwrap_or(0);
        let gid = c.event.attributes.as_ref().map_or(0, |a| a.gid);
        let mtime = c.event.mtime.unwrap_or(0);
        let meta = crate::forensics::archive::TarEntryMeta {
            size: c.event.size,
            mode,
            uid,
            gid,
            mtime,
        };
        let computed = tar.add_streamed(&rel_str, meta, |out| {
            recovery.stream(c.event.clone(), &mut phase.watch(out))
        })?;
        phase.advance()?;
        if computed.content_sha256 != c.content_sha256
            || computed.event.status != c.event.status
            || computed.damaged_ranges != c.damaged_ranges
        {
            return Err(Error::Invalid(
                "dump bytes or allocation differ from catalog".into(),
            ));
        }
        sha256sums.push_str(&format!("{}  {}\n", c.content_sha256, rel_str));
        let mut row = serde_json::to_value(&c)?;
        row["ok"] = json!(matches!(c.event.status.as_str(), "VERIFIED" | "LIVE"));
        mapped.describe(&mut row);
        manifest.push(row);
    }

    let mut log_bytes = Vec::new();
    writeln!(
        log_bytes,
        "necrofs {}\nSource SHA-256: {}\nArchive format: {}\nCandidates written: {}\nMetadata blocks replayed: {}",
        env!("CARGO_PKG_VERSION"),
        digest.as_deref().unwrap_or("skipped (targeted --only)"),
        kind.as_str(),
        manifest.len(),
        view.replayed
    )?;
    for w in &view.warnings {
        writeln!(log_bytes, "Warning: {w}")?;
    }
    tar.add_bytes("recovery.log", &log_bytes)?;
    sha256sums.push_str(&format!("{:x}  recovery.log\n", Sha256::digest(&log_bytes)));

    let mut result = json!({
        "source_sha256": digest,
        "warnings": view.warnings,
        "replayed_blocks": view.replayed,
        "archive_format": kind.as_str(),
        "archive_path": destination.path.to_string_lossy(),
        "files": manifest
    });
    if opts.scan.is_targeted() {
        result["scan_kind"] = json!("targeted");
        result["only"] = json!(opts.scan.only);
        result["not_examined"] = json!(TARGETED_NOT_EXAMINED);
    }
    if !limits_reached.is_empty() {
        result["limits_reached"] = json!(limits_reached);
    }
    let mut manifest_bytes = serde_json::to_vec_pretty(&result)?;
    manifest_bytes.push(b'\n');
    tar.add_bytes("manifest.json", &manifest_bytes)?;
    sha256sums.push_str(&format!(
        "{:x}  manifest.json\n",
        Sha256::digest(&manifest_bytes)
    ));
    tar.add_bytes("SHA256SUMS", sha256sums.as_bytes())?;

    let encoder = tar.finish()?;
    let hashing = encoder.finish()?;
    let (_file, archive_bytes, archive_sha256) = hashing.finish()?;
    result["archive_size_bytes"] = json!(archive_bytes);
    result["archive_sha256"] = json!(archive_sha256);

    Ok(Staged {
        staging,
        archive_file: Some(temp),
        formatter: None,
        manifest,
        result,
        log: None,
        file: None,
        digest,
        limits_reached,
    })
}

/// Check that the source did not change while it was written out, then publish the dump.
pub(crate) fn publish(
    staged: Staged,
    destination: &Destination,
    source: &Source,
    reader: &mut BlockReader,
    progress: &Progress,
) -> Result<Option<Exported>> {
    publish_with_check(staged, destination, source, reader, None, progress)
}

/// Check source stability (full SHA-256 when `digest` is recorded, or `sentinel` in targeted mode)
/// and publish the staged dump.
pub(crate) fn publish_with_check(
    staged: Staged,
    destination: &Destination,
    source: &Source,
    reader: &mut BlockReader,
    sentinel: Option<&Sentinel<'_>>,
    progress: &Progress,
) -> Result<Option<Exported>> {
    let Staged {
        staging,
        archive_file,
        formatter,
        manifest,
        result,
        log,
        file,
        digest,
        limits_reached,
    } = staged;
    let target = &destination.path;
    if let Some(digest) = digest {
        if self::digest(reader, progress, None)? != digest {
            return Err(Error::Invalid("source changed during dump".into()));
        }
    } else if let Some(sentinel) = sentinel {
        sentinel.check(reader)?;
    }
    source.recheck()?;
    if reader.impaired() && manifest.iter().any(|row| row["ok"] == true) {
        return Err(Error::Invalid(
            "read errors during dump invalidate verified files".into(),
        ));
    }
    if let Some(archive_temp) = archive_file {
        source.assert_not_on_source(target)?;
        archive_temp.persist_noclobber(target).map_err(|e| {
            if e.error.kind() == io::ErrorKind::AlreadyExists {
                Error::Output(format!(
                    "archive destination {} already exists",
                    target.display()
                ))
            } else {
                Error::Io(e.error)
            }
        })?;
    } else if let Some(formatter) = formatter {
        let mut expected = export::manifest_files(&manifest)?;
        let mut manifest_hash = Sha256::new();
        serde_json::to_writer_pretty(&mut manifest_hash, &result)?;
        manifest_hash.update(b"\n");
        let manifest_len = file
            .as_ref()
            .ok_or_else(|| Error::Invalid("missing staged manifest file".into()))?
            .metadata()?
            .len();
        expected.insert(
            "/manifest.json".into(),
            ExpectedFile {
                size: manifest_len,
                hash: format!("{:x}", manifest_hash.finalize()),
                attributes: None,
            },
        );
        let mut log_hash = Sha256::new();
        let size = io::copy(
            &mut File::open(staging.path().join("recovery.log"))?,
            &mut log_hash,
        )?;
        expected.insert(
            "/recovery.log".into(),
            ExpectedFile {
                size,
                hash: format!("{:x}", log_hash.finalize()),
                attributes: None,
            },
        );
        let image = formatter.finish(staging.path())?;
        destination.publish(source, image, &expected, progress)?;
    } else {
        source.assert_not_on_source(target)?;
        // Windows cannot rename a directory while files inside it are open.
        drop((log, file));
        crate::safety::platform::output::publish_dir(staging.path(), target)?;
        let _published = staging.keep();
    }
    Ok(Some(Exported {
        target: target.clone(),
        files: manifest.len(),
        manifest: result,
        limits_reached,
    }))
}

fn write_directory_file(
    recovery: &mut dyn Files,
    c: &Candidate,
    path: &Path,
    written: &mut crate::progress::Phase<'_>,
    verify: Option<&mut crate::progress::Phase<'_>>,
) -> Result<Candidate> {
    let directory = path
        .parent()
        .ok_or_else(|| Error::Invalid("missing output parent".into()))?;
    fs::create_dir_all(directory)?;
    let mut file = File::create_new(path)?;
    let computed = recovery.stream(c.event.clone(), &mut written.watch(&mut file))?;
    file.flush()?;
    written.advance()?;
    if let Some(phase) = verify {
        let mut hash = Sha256::new();
        io::copy(&mut File::open(path)?, &mut phase.watch(&mut hash))?;
        if format!("{:x}", hash.finalize()) != c.content_sha256 {
            return Err(Error::Invalid("recovered output hash mismatch".into()));
        }
        phase.advance()?;
    }
    let Some(mtime) = c.event.mtime else {
        return Ok(computed);
    };
    let seconds = Duration::from_secs(mtime.unsigned_abs());
    let mtime = if mtime < 0 {
        UNIX_EPOCH.checked_sub(seconds)
    } else {
        UNIX_EPOCH.checked_add(seconds)
    }
    .ok_or_else(|| Error::Invalid("mtime out of range".into()))?;
    // Ext stores the fractional part after the signed whole second, even before 1970.
    let nanos = c
        .event
        .attributes
        .as_ref()
        .map_or(0, |a| a.mtime.extra >> 2);
    if nanos >= 1_000_000_000 {
        return Err(Error::Invalid("invalid inode mtime nanoseconds".into()));
    }
    let mtime = mtime
        .checked_add(Duration::from_nanos(u64::from(nanos)))
        .ok_or_else(|| Error::Invalid("mtime out of range".into()))?;
    file.set_times(FileTimes::new().set_modified(mtime))?;
    Ok(computed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::Selection;
    use clap::Parser;
    use std::path::PathBuf;

    /// Unpack a stored fixture image without any outside program.
    fn fixture(dir: &Path, archive: &str) -> PathBuf {
        use std::io::Read;
        let image = dir.join("source.img");
        let packed = fs::read(archive).unwrap();
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(packed.as_slice()).unwrap();
        let mut bytes = Vec::new();
        decoder.read_to_end(&mut bytes).unwrap();
        fs::write(&image, bytes).unwrap();
        image
    }

    /// Open the whole of an image the way every command does.
    fn evidence(image: &Path) -> Result<Evidence> {
        let (source, reader) = Selection::default().open(image)?;
        Evidence::open(source, reader)
    }

    fn options(image: &Path, catalog: &Path) -> Scan {
        options_with(image, catalog, &[])
    }

    fn options_with(image: &Path, catalog: &Path, extra: &[&str]) -> Scan {
        let mut args: Vec<&std::ffi::OsStr> = vec![
            "necrofs".as_ref(),
            "filter".as_ref(),
            "--source".as_ref(),
            image.as_os_str(),
            "--catalog".as_ref(),
            catalog.as_os_str(),
        ];
        args.extend(extra.iter().map(std::ffi::OsStr::new));
        let cli = crate::cli::Cli::try_parse_from(args).ok().unwrap();
        match cli.command {
            crate::cli::Cmd::Filter(scan) => scan,
            _ => unreachable!(),
        }
    }

    fn full_scan(image: &Path, catalog: &Path, keep: Keep) -> Result<bool> {
        let opts = options(image, catalog);
        let mut input = evidence(image)?;
        let found = input.inventory(&opts, keep, &Progress::new(false), |_, _, _| Ok(()))?;
        Ok(found.resumed)
    }

    /// Everything a catalog says about the source, except whether its scan was continued.
    fn contents(catalog: &Path) -> Vec<String> {
        let db = rusqlite::Connection::open(catalog).unwrap();
        let mut all = Vec::new();
        for query in [
            "SELECT record_json FROM candidates ORDER BY rowid",
            "SELECT sha256||warnings||region_start||'+'||region_len FROM source",
            "SELECT seq||' '||first_jblk||' '||n_blocks FROM journal_tx ORDER BY rowid",
            "SELECT ino||' '||seq||' '||extents_json FROM journal_inode_versions ORDER BY rowid",
            "SELECT dir_ino||' '||ino||' '||name FROM journal_dirents ORDER BY rowid",
            "SELECT source||operation||target_name FROM io_edges ORDER BY 1",
            "SELECT scan_kind||groups_total||' '||groups_done||' '||complete FROM scan_progress",
        ] {
            let mut q = db.prepare(query).unwrap();
            let rows = q.query_map([], |r| r.get::<_, String>(0)).unwrap();
            all.extend(rows.map(|row| row.unwrap()));
            all.push("--".into());
        }
        all
    }

    #[test]
    fn an_interrupted_full_scan_continues_to_the_same_catalog() {
        // 1 KiB blocks, eight block groups: seven boundaries per search stage.
        for archive in [
            "tests/fixtures/images/F2/deleted.img.zst",
            "tests/fixtures/recovery/F2-S6/deleted.img.zst",
        ] {
            let dir = tempfile::tempdir_in(".").unwrap();
            let image = fixture(dir.path(), archive);
            let whole = dir.path().join("whole.sqlite");
            assert!(!full_scan(&image, &whole, Keep::Progress).unwrap());
            assert!(!catalog::progress_path(&whole).exists());
            let expected = contents(&whole);
            assert!(
                expected.iter().any(|row| row == "full8 8 1"),
                "{expected:?}"
            );
            for stops in [
                vec![1],
                vec![5],
                vec![9],
                vec![13],
                vec![2, 3, 4],
                vec![7, 7],
            ] {
                let catalog = dir.path().join(format!("cut-{stops:?}.sqlite"));
                for stop in &stops {
                    let error = full_scan(&image, &catalog, Keep::StopAfter(*stop))
                        .err()
                        .unwrap();
                    assert_eq!(error.to_string(), "interrupted by the test");
                    assert!(catalog::progress_path(&catalog).exists() && !catalog.exists());
                }
                assert!(
                    full_scan(&image, &catalog, Keep::Progress).unwrap(),
                    "{stops:?}"
                );
                assert_eq!(contents(&catalog), expected, "{archive} {stops:?}");
                assert!(!catalog::progress_path(&catalog).exists());
            }
        }
    }

    #[test]
    fn progress_of_other_bytes_is_never_continued() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let image = fixture(dir.path(), "tests/fixtures/images/F2/deleted.img.zst");
        let catalog = dir.path().join("case.sqlite");
        full_scan(&image, &catalog, Keep::StopAfter(3))
            .err()
            .unwrap();
        let progress = catalog::progress_path(&catalog);
        let saved = fs::read(&progress).unwrap();
        // One byte of unused space changes. The earlier progress describes other bytes now.
        let mut bytes = fs::read(&image).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&image, &bytes).unwrap();
        let error = full_scan(&image, &catalog, Keep::Progress).err().unwrap();
        assert!(
            error.to_string().contains("source bytes are different"),
            "{error}"
        );
        assert!(!catalog.exists());
        assert_eq!(
            fs::read(&progress).unwrap(),
            saved,
            "progress must be left for the user"
        );
        // The same bytes at another offset of a disk are a different selection.
        bytes[last] ^= 1;
        let length = bytes.len() as u64;
        let disk = dir.path().join("disk.img");
        fs::write(&disk, [bytes.as_slice(), bytes.as_slice()].concat()).unwrap();
        let scan = |start, keep| {
            let opts = options(&disk, &dir.path().join("disk.sqlite"));
            let part = Selection {
                offset: Some(start),
                length: Some(length),
                ..Selection::default()
            };
            let (source, reader) = part.open(&disk).unwrap();
            let mut input = Evidence::open(source, reader).unwrap();
            input
                .inventory(&opts, keep, &Progress::new(false), |_, _, _| Ok(()))
                .map(|found| found.resumed)
        };
        scan(0, Keep::StopAfter(2)).err().unwrap();
        let error = scan(length, Keep::Progress).err().unwrap();
        assert!(error.to_string().contains("another byte range"), "{error}");
        assert!(scan(0, Keep::Progress).unwrap());
        // The finished catalog is bound to its byte range in the same way.
        let error = scan(length, Keep::Progress).err().unwrap();
        assert!(error.to_string().contains("bytes 0+67108864"), "{error}");
        fs::write(&image, &bytes).unwrap();
        // A file that is not ours is not touched either.
        fs::write(&progress, b"not a database").unwrap();
        assert!(full_scan(&image, &catalog, Keep::Progress).is_err());
        assert_eq!(fs::read(&progress).unwrap(), b"not a database");
    }

    #[test]
    fn a_source_whose_path_vanished_is_unplugged_only_when_the_device_says_so() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let image = fixture(dir.path(), "tests/fixtures/images/F1/deleted.img.zst");
        let (source, mut reader) = Selection::default().open(&image).unwrap();
        let sentinel = Sentinel::new(&source, &mut reader).unwrap();
        drop(reader);
        fs::rename(&image, dir.path().join("elsewhere")).unwrap();
        let gone = sentinel.verify(|_| Err(Error::Gone("read at byte 1024 failed".into())));
        assert_eq!(gone.unwrap_err().code(), 23);
        // The bytes still answer: the path changed, and that is what is reported.
        let changed = sentinel.verify(|_| Ok(()));
        assert_eq!(changed.unwrap_err().code(), 1);
    }

    #[test]
    fn progress_of_a_disk_that_is_certainly_another_one_stops_at_once() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let image = fixture(dir.path(), "tests/fixtures/images/F2/deleted.img.zst");
        let catalog = dir.path().join("case.sqlite");
        full_scan(&image, &catalog, Keep::StopAfter(3))
            .err()
            .unwrap();
        let progress = catalog::progress_path(&catalog);
        let saved = fs::read(&progress).unwrap();
        let original = fs::read(&image).unwrap();
        // The progress file remembers which disk it belongs to.
        let before = catalog::remembered_disk(&catalog).unwrap();
        assert_eq!(before.size_bytes, original.len() as u64);
        assert_eq!(before.sector_size, 512);
        assert!(before.content.is_some());
        // An image file has no model or serial number: its identity alone never says "same".
        assert_eq!((&before.model, &before.serial), (&None, &None));
        let refused = |why: &str| {
            let error = full_scan(&image, &catalog, Keep::Progress).err().unwrap();
            assert!(error.to_string().contains(why), "{error}");
            assert!(!catalog.exists());
            assert_eq!(fs::read(&progress).unwrap(), saved, "progress was touched");
        };
        // Another disk of the same size: its first megabyte holds other bytes. The
        // identity settles it, so the answer comes before the whole source is hashed.
        let mut other = original.clone();
        other[100] ^= 1; // unused bytes in front of the superblock
        fs::write(&image, &other).unwrap();
        refused("of a different disk");
        // A disk of another size.
        let mut longer = original.clone();
        longer.extend_from_slice(&[0u8; 4096]);
        fs::write(&image, &longer).unwrap();
        refused("of a different disk");
        // A disk that looks the same in every sampled respect is still not continued on
        // trust: one changed byte beyond the sample is found by the full hash.
        let mut subtle = original.clone();
        let last = subtle.len() - 1;
        subtle[last] ^= 1;
        fs::write(&image, &subtle).unwrap();
        refused("source bytes are different");
        // The disk itself comes back: the scan continues and finishes.
        fs::write(&image, &original).unwrap();
        assert!(full_scan(&image, &catalog, Keep::Progress).unwrap());
        assert!(catalog.exists() && !progress.exists());
        // A dry look (filter, dump --dry-run) never reads or judges a progress file.
        let elsewhere = dir.path().join("dry.sqlite");
        full_scan(&image, &elsewhere, Keep::StopAfter(2))
            .err()
            .unwrap();
        fs::write(&image, &other).unwrap();
        assert!(!full_scan(&image, &elsewhere, Keep::Nothing).unwrap());
    }

    #[test]
    fn a_reached_free_space_limit_is_announced_and_raised_only_with_another_catalog() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let image = fixture(dir.path(), "tests/fixtures/images/F2/deleted.img.zst");
        // Six one-block scripts in a block group the filesystem never used, placed the
        // way tests/stage5_limits.py places its 4,100 (1 KiB blocks, group 3).
        let mut bytes = fs::read(&image).unwrap();
        let flags_at = 2048 + 64 * 3 + 18;
        bytes[flags_at] |= 2;
        let first = (1 + 8192 * 3 + 2048) * 1024;
        for block in bytes[first..first + 6 * 1024].chunks_mut(1024) {
            block.fill(0);
            block[..9].copy_from_slice(b"print(1)\n");
        }
        fs::write(&image, &bytes).unwrap();
        let scan = |catalog: &Path, extra: &[&str], keep: Keep| {
            let opts = options_with(&image, catalog, extra);
            let mut input = evidence(&image)?;
            input
                .inventory(&opts, keep, &Progress::new(false), |_, _, _| Ok(()))
                .map(|found| found.view)
        };
        let inferred = |view: &Snapshot| {
            view.rows
                .iter()
                .filter(|c| c.event.evidence.engine != history::Engine::Journal)
                .count()
        };
        const THREE: [&str; 2] = ["--max-inferred-files", "3"];
        const MANY: [&str; 2] = ["--max-inferred-files", "100"];
        let small = dir.path().join("three.sqlite");
        let mut view = scan(&small, &THREE, Keep::Progress).unwrap();
        assert_eq!(inferred(&view), 3);
        assert_eq!(view.limits.files, 3);
        // The report says so in a warning of its own and names the option and its value.
        let reached = view.announce_limits();
        assert_eq!(reached.len(), 1);
        assert_eq!(
            (reached[0].option, reached[0].value),
            ("--max-inferred-files", 3)
        );
        let loud: Vec<_> = view
            .warnings
            .iter()
            .filter(|w| w.starts_with("FREE_SPACE_LIMIT_REACHED LIMIT REACHED"))
            .collect();
        assert_eq!(loud.len(), 1, "{:?}", view.warnings);
        assert!(loud[0].contains("--max-inferred-files 3"), "{loud:?}");
        assert_eq!(view.announce_limits().len(), 1);
        assert_eq!(
            view.warnings
                .iter()
                .filter(|w| w.starts_with("FREE_SPACE_LIMIT_REACHED"))
                .count(),
            1,
            "announced once"
        );
        // The same catalog answers the same or a lower limit, and says again that it stopped.
        let mut again = scan(&small, &THREE, Keep::Progress).unwrap();
        assert_eq!((inferred(&again), again.announce_limits().len()), (3, 1));
        assert_eq!(inferred(&scan(&small, &[], Keep::Nothing).unwrap()), 3);
        // A higher limit is not answered from it, and it is not replaced either.
        let kept = fs::read(&small).unwrap();
        let error = scan(&small, &MANY, Keep::Progress).err().unwrap();
        assert!(
            error.to_string().contains("--max-inferred-files 3")
                && error.to_string().contains("another --catalog"),
            "{error}"
        );
        assert_eq!(fs::read(&small).unwrap(), kept);
        // Another catalog with the higher limit finds the rest and reports no limit.
        let large = dir.path().join("many.sqlite");
        let mut all = scan(&large, &MANY, Keep::Progress).unwrap();
        assert!(inferred(&all) >= 6, "{}", inferred(&all));
        assert!(all.announce_limits().is_empty());
        assert!(!all.warnings.iter().any(|w| w.contains("LIMIT REACHED")));
        // An interrupted scan is continued only with the limits it was started with.
        let cut = dir.path().join("cut.sqlite");
        scan(&cut, &THREE, Keep::StopAfter(9)).err().unwrap();
        let error = scan(&cut, &MANY, Keep::Progress).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("started with --max-inferred-files 3"),
            "{error}"
        );
        assert!(!cut.exists() && catalog::progress_path(&cut).exists());
        // Without the option the scan goes on with the limit it was started with.
        let mut resumed = scan(&cut, &[], Keep::Progress).unwrap();
        assert_eq!((inferred(&resumed), resumed.limits.files), (3, 3));
        assert_eq!(resumed.announce_limits().len(), 1);
    }

    /// TESTING 7.5: flip whole blocks of fixed images and require an answer, never a panic.
    #[test]
    fn a_hundred_flipped_blocks_never_panic() {
        use std::io::{Seek, SeekFrom};
        let quiet = Progress::new(false);
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            // xorshift: the same hundred variants on every run.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (mut answered, mut refused) = (0, 0);
        for (archive, block) in [
            ("tests/fixtures/images/F1/deleted.img.zst", 4096usize),
            ("tests/fixtures/images/F4/deleted.img.zst", 4096),
            ("tests/fixtures/recovery/F2-S4/deleted.img.zst", 1024),
            ("tests/fixtures/stage5/S7/deleted.img.zst", 4096),
        ] {
            let dir = tempfile::tempdir_in(".").unwrap();
            let image = fixture(dir.path(), archive);
            let bytes = fs::read(&image).unwrap();
            // Blocks that hold something: metadata, journal and file data.
            let used: Vec<usize> = bytes
                .chunks_exact(block)
                .enumerate()
                .filter(|(_, b)| b.iter().any(|x| *x != 0))
                .map(|(i, _)| i)
                .collect();
            let mut file = fs::OpenOptions::new().write(true).open(&image).unwrap();
            let mut put = |bytes: &[u8], at: usize| {
                file.seek(SeekFrom::Start(at as u64)).unwrap();
                file.write_all(bytes).unwrap();
                file.flush().unwrap();
            };
            for round in 0..25 {
                let victim = used[(next() % used.len() as u64) as usize];
                let original = &bytes[victim * block..(victim + 1) * block];
                let flipped: Vec<u8> = original.iter().map(|b| !b).collect();
                put(&flipped, victim * block);
                // A flipped superblock block can make the source unopenable: also an answer.
                let outcome = Selection::default()
                    .open(&image)
                    .and_then(|(source, reader)| quick_evidence(source, reader, &quiet));
                match outcome {
                    Ok(_) => answered += 1,
                    Err(_) => refused += 1,
                }
                // Every fifth variant also runs the free-space search, without a catalog.
                if round % 5 == 0 {
                    let opts = options(&image, &dir.path().join("unused.sqlite"));
                    if let Ok(mut input) = evidence(&image) {
                        let _ = input.inventory(&opts, Keep::Nothing, &quiet, |_, _, _| Ok(()));
                    }
                }
                put(original, victim * block);
            }
        }
        assert_eq!(answered + refused, 100);
        assert!(answered > 0, "every variant was refused");
    }

    /// Mount states are fabricated as Linux mount tables and sysfs trees.
    #[cfg(target_os = "linux")]
    mod mounted {
        use super::*;
        use crate::safety::platform::guard::{Probe, Source as LocalSource};
        use std::{cell::RefCell, os::unix::fs::symlink, rc::Rc};

        fn open(source: LocalSource) -> Evidence {
            let reader = BlockReader::open(&source.path, &source.metadata).unwrap();
            Evidence::open(source.into(), reader).unwrap()
        }

        /// A fabricated host on which `image` is attached to loop device 7:1.
        fn loop_host(image: &Path) -> tempfile::TempDir {
            use std::os::unix::ffi::OsStrExt;
            let dir = tempfile::tempdir().unwrap();
            let node = dir.path().join("class/block/loop1");
            for part in ["holders", "slaves", "loop"] {
                fs::create_dir_all(node.join(part)).unwrap();
            }
            fs::write(node.join("dev"), "7:1").unwrap();
            fs::write(node.join("loop/backing_file"), image.as_os_str().as_bytes()).unwrap();
            fs::write(node.join("loop/offset"), "0").unwrap();
            fs::write(node.join("loop/sizelimit"), "0").unwrap();
            fs::create_dir_all(dir.path().join("dev/block")).unwrap();
            symlink(&node, dir.path().join("dev/block/7:1")).unwrap();
            dir
        }

        const RO: &[u8] = b"30 1 7:1 / /mnt/evidence ro - ext4 /dev/loop1 ro\n";
        const RW: &[u8] = b"30 1 7:1 / /mnt/evidence rw - ext4 /dev/loop1 rw\n";

        #[test]
        fn read_only_mount_is_scanned_with_a_warning_and_writable_is_refused() {
            let dir = tempfile::tempdir_in(".").unwrap();
            let image = fixture(dir.path(), "tests/fixtures/images/F1/deleted.img.zst");
            let host = loop_host(&image);
            let source = |text: &[u8]| {
                let table = Rc::new(RefCell::new(text.to_vec()));
                let source =
                    LocalSource::resolve_with(&image, Probe::fixed(host.path(), table)).unwrap();
                let reader = BlockReader::open(&source.path, &source.metadata).unwrap();
                (source.into(), reader)
            };
            let quiet = Progress::new(false);
            let (ro, reader) = source(RO);
            let quick = quick_evidence(ro, reader, &quiet).unwrap();
            assert_eq!(quick.input.access, Access::ReadOnlyMount);
            assert_eq!(quick.rows.len(), 9);
            assert!(
                quick
                    .history
                    .journal
                    .warnings
                    .iter()
                    .any(|w| w == "READ_ONLY_MOUNT")
            );
            let (rw, reader) = source(RW);
            let error = quick_evidence(rw, reader, &quiet).err().unwrap();
            assert_eq!(error.code(), 22);
            assert!(error.to_string().contains("/mnt/evidence"));
            // The full scan uses the same decision and still forbids output inside the mount.
            let catalog = dir.path().join("case.sqlite");
            let opts = options(&image, &catalog);
            let (ro, reader) = source(RO);
            let mut input = Evidence::open(ro, reader).unwrap();
            let found = input
                .inventory(&opts, Keep::Progress, &quiet, |_, _, _| Ok(()))
                .unwrap();
            assert_eq!(found.view.rows.len(), 9);
            // A directory that contains the source's mount point stays forbidden as output.
            assert!(
                input
                    .source
                    .assert_not_on_source(Path::new("/mnt"))
                    .is_err()
            );
            let (rw, reader) = source(RW);
            assert!(Evidence::open(rw, reader).is_err());
        }

        #[test]
        fn a_source_that_becomes_writable_during_the_scan_yields_no_result() {
            let dir = tempfile::tempdir_in(".").unwrap();
            let image = fixture(dir.path(), "tests/fixtures/images/F2/deleted.img.zst");
            let host = loop_host(&image);
            let quiet = Progress::new(false);
            // The mount table changes after the first look, before the scan re-examines it.
            let table = Rc::new(RefCell::new(RO.to_vec()));
            let source =
                LocalSource::resolve_with(&image, Probe::fixed(host.path(), table.clone()))
                    .unwrap();
            let input = open(source);
            *table.borrow_mut() = RW.to_vec();
            let Evidence {
                source,
                mut reader,
                fs,
                ..
            } = input;
            let sentinel = Sentinel::new(&source, &mut reader).unwrap();
            let error = sentinel.check(&mut reader).unwrap_err();
            assert_eq!(error.code(), 22);
            assert!(error.to_string().contains("became writable"), "{error}");
            drop(fs);
            // The same change in the middle of a full scan stops it at a block-group boundary.
            *table.borrow_mut() = RO.to_vec();
            let source =
                LocalSource::resolve_with(&image, Probe::fixed(host.path(), table.clone()))
                    .unwrap();
            let catalog = dir.path().join("case.sqlite");
            let opts = options(&image, &catalog);
            let mut input = open(source);
            let seen = std::cell::Cell::new(0);
            let watched = Progress::new(false);
            let result = input.inventory(&opts, Keep::StopAfter(u64::MAX), &watched, |_, _, _| {
                seen.set(seen.get() + 1);
                Ok(())
            });
            assert!(
                result.is_ok() && seen.get() == 1,
                "an unchanged read-only source completes"
            );
            fs::remove_file(&catalog).unwrap();
            let flip = table.clone();
            let source =
                LocalSource::resolve_with(&image, Probe::fixed(host.path(), table)).unwrap();
            let mut input = open(source);
            *flip.borrow_mut() = RW.to_vec();
            let error = input
                .inventory(&opts, Keep::Progress, &quiet, |_, _, _| Ok(()))
                .err()
                .unwrap();
            assert_eq!(error.code(), 22);
            assert!(
                !catalog.exists(),
                "no catalog is published for a changed source"
            );
            // Bytes of the superblock changing (what any read-write mount does) is caught too.
            let (plain, mut reader) = Selection::default().open(&image).unwrap();
            let sentinel = Sentinel::new(&plain, &mut reader).unwrap();
            sentinel.check(&mut reader).unwrap();
            let mut sentinel = sentinel;
            sentinel.superblock[0x34] ^= 1; // mount count
            assert_eq!(sentinel.check(&mut reader).unwrap_err().code(), 1);
        }
    }
}
