//! 4-phase multi-pass bad-sector imaging engine parameterized over [`RescueSource`].
//!
//! Phases:
//! - **Phase 0 (`priority`)**: Copy Tier 1/2/3 priority ranges first (skipping already `+` ranges).
//! - **Phase 1 (`copy`)**: Fast forward copy at `cluster_size`; on error, mark `*` (`NonTrimmed`)
//!   and skip ahead by `skip_size` (doubling up to `max_skip` on consecutive failures). Sweeps
//!   remaining `?` gaps after reaching the end of the source so no region is left untried.
//! - **Phase 2a (`trim`)**: Trim `*` ranges forward sector-by-sector until the first bad sector,
//!   marking the intact prefix `+` and the remainder `/` (`NonScraped`).
//! - **Phase 2b (`scrape`)**: Scrape `/` ranges in reverse sector-by-sector from the trailing edge;
//!   intact sectors become `+`, failing sectors become `-` (`BadSector`).
//! - **Phase 3 (`retry`)**: Retry remaining `/` and `-` sectors sector-by-sector up to `retries`
//!   rounds; permanently unreadable sectors remain `-` and are zero-filled in the output image.

use super::{
    mapfile::{BlockStatus, RescueMap},
    priority::PriorityRange,
};
use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Seek, SeekFrom, Write},
    path::Path,
    time::{Duration, Instant},
};

const DEFAULT_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;

/// Abstract random-access read-only source consumed by the rescue engine.
///
/// Both real [`BlockReader`] handles and deterministic fault-injecting test doubles implement
/// this exact trait.
pub trait RescueSource {
    /// Total readable length in bytes.
    fn len(&self) -> u64;
    /// True when the source contains zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Logical sector size in bytes (minimum 512).
    fn sector_size(&self) -> u32;
    /// Read exactly `buf.len()` bytes starting at `offset`.
    /// Must return `Err` on unreadable media instead of zero-filling.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    /// Return `true` when `err` represents a disconnected device (not a media bad sector).
    fn is_source_gone(&self, _err: &io::Error) -> bool {
        false
    }
}

/// [`RescueSource`] adapter wrapping a real read-only [`BlockReader`] using `read_shared`
/// (bypassing internal retry/zero-fill so the rescue engine controls passes and mapfile state).
pub struct BlockReaderSource<'a> {
    reader: &'a BlockReader,
    last_gone: bool,
}

impl<'a> BlockReaderSource<'a> {
    /// Wrap an already opened read-only [`BlockReader`].
    pub fn new(reader: &'a BlockReader) -> Self {
        Self {
            reader,
            last_gone: false,
        }
    }
}

impl RescueSource for BlockReaderSource<'_> {
    fn len(&self) -> u64 {
        self.reader.length
    }

    fn sector_size(&self) -> u32 {
        self.reader.sector_size().max(512)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.last_gone = false;
        match self.reader.read_shared(offset, buf) {
            Ok(()) => Ok(()),
            Err(Error::Gone(msg)) => {
                self.last_gone = true;
                Err(io::Error::other(msg))
            }
            Err(Error::Io(e)) => Err(e),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }

    fn is_source_gone(&self, _err: &io::Error) -> bool {
        self.last_gone
    }
}

/// Tunable parameters controlling the 4-phase rescue engine.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub sector_size: u32,
    pub cluster_size: u64,
    pub skip_size: u64,
    pub max_skip: u64,
    pub retries: u32,
    pub max_bytes: Option<u64>,
    pub checkpoint_interval: Duration,
    pub checkpoint_bytes: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            sector_size: 512,
            cluster_size: 64 * 1024,
            skip_size: 64 * 1024,
            max_skip: 1024 * 1024,
            retries: 1,
            max_bytes: None,
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
            checkpoint_bytes: DEFAULT_CHECKPOINT_BYTES,
        }
    }
}

/// Outcome returned by [`run_engine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineOutcome {
    pub rescued_bytes: u64,
    pub bad_bytes: u64,
    pub non_tried_bytes: u64,
    pub non_trimmed_bytes: u64,
    pub non_scraped_bytes: u64,
    pub bad_areas: u64,
    pub passes_completed: u32,
    pub priority_ranges_rescued: u64,
    pub bytes_processed_this_run: u64,
    pub phase: String,
    pub complete: bool,
    pub budget_exhausted: bool,
}

/// Optional callback invoked after each completed phase (or when a phase hits `--max-bytes`).
pub type PhaseCallback<'a> = dyn FnMut(&str, &RescueMap) + 'a;

struct Checkpointer<'a, 'b, 'c> {
    map_path: Option<&'a Path>,
    interval: Duration,
    byte_step: u64,
    last_time: Instant,
    bytes_since: u64,
    on_phase: Option<&'b mut PhaseCallback<'c>>,
}

impl Checkpointer<'_, '_, '_> {
    fn maybe_save(&mut self, map: &RescueMap, force: bool) -> Result<()> {
        if !force && self.bytes_since < self.byte_step && self.last_time.elapsed() < self.interval {
            return Ok(());
        }
        if let Some(path) = self.map_path {
            map.save_atomic(path)?;
        }
        self.last_time = Instant::now();
        self.bytes_since = 0;
        Ok(())
    }

    fn record_phase(&mut self, label: &str, map: &RescueMap) -> Result<()> {
        if let Some(cb) = self.on_phase.as_deref_mut() {
            cb(label, map);
        }
        self.maybe_save(map, true)
    }
}

/// Execute the 4-phase multi-pass copier against `source`, writing rescued bytes and zeros for
/// permanently unreadable sectors into `out`, and updating `map` atomically at `map_path`.
pub fn run_engine<S, W>(
    source: &mut S,
    out: &mut W,
    map: &mut RescueMap,
    priority_ranges: &[PriorityRange],
    cfg: &EngineConfig,
    map_path: Option<&Path>,
    on_phase: Option<&mut PhaseCallback<'_>>,
) -> Result<EngineOutcome>
where
    S: RescueSource + ?Sized,
    W: Write + Seek,
{
    run_engine_with_progress(
        source,
        out,
        map,
        priority_ranges,
        cfg,
        map_path,
        on_phase,
        None,
    )
}

/// Same as [`run_engine`], optionally publishing live telemetry and honoring stop requests via [`crate::progress::Progress`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_engine_with_progress<S, W>(
    source: &mut S,
    out: &mut W,
    map: &mut RescueMap,
    priority_ranges: &[PriorityRange],
    cfg: &EngineConfig,
    map_path: Option<&Path>,
    on_phase: Option<&mut PhaseCallback<'_>>,
    progress: Option<&crate::progress::Progress>,
) -> Result<EngineOutcome>
where
    S: RescueSource + ?Sized,
    W: Write + Seek,
{
    let total = source.len();
    if map.source_len != total {
        return Err(Error::Invalid(format!(
            "rescue mapfile source size mismatch: mapfile has {}, source has {total}",
            map.source_len
        )));
    }
    let sector = u64::from(cfg.sector_size.max(512));
    let cluster = cfg.cluster_size.max(sector);
    let skip_init = cfg.skip_size;
    let max_skip = cfg.max_skip.max(skip_init);

    let mut ckpt = Checkpointer {
        map_path,
        interval: cfg.checkpoint_interval,
        byte_step: cfg.checkpoint_bytes.max(1),
        last_time: Instant::now(),
        bytes_since: 0,
        on_phase,
    };

    if total == 0 {
        map.current_phase = "finished".to_owned();
        map.current_pos = 0;
        map.current_status = BlockStatus::Finished;
        ckpt.record_phase("finished", map)?;
        let st = map.stats();
        return Ok(EngineOutcome {
            rescued_bytes: st.rescued_bytes,
            bad_bytes: st.bad_bytes,
            non_tried_bytes: st.non_tried_bytes,
            non_trimmed_bytes: st.non_trimmed_bytes,
            non_scraped_bytes: st.non_scraped_bytes,
            bad_areas: st.bad_areas,
            passes_completed: map.passes_completed,
            priority_ranges_rescued: map.priority_ranges_rescued,
            bytes_processed_this_run: 0,
            phase: map.current_phase.clone(),
            complete: true,
            budget_exhausted: false,
        });
    }

    let mut buf = vec![0u8; cluster as usize];
    let zeros = vec![0u8; sector as usize];
    let mut processed: u64 = 0;
    let mut budget_hit = false;

    let take_budget = |wanted: u64, processed: u64| -> u64 {
        match cfg.max_bytes {
            Some(max) => {
                let rem = max.saturating_sub(processed);
                wanted.min(rem)
            }
            None => wanted,
        }
    };

    let gone_err =
        |map: &RescueMap, ckpt: &mut Checkpointer<'_, '_, '_>, pos: u64, err: &io::Error| {
            let _ = ckpt.maybe_save(map, true);
            Error::Gone(format!("read at byte {pos} failed: {err}"))
        };
    let mut telemetry_rescued = map.stats().rescued_bytes;
    if let Some(p) = progress {
        p.set_total_bytes(total);
        p.set_block_size(cfg.sector_size.max(512));
        p.set_bytes_read(telemetry_rescued);
    }
    let check_stop = |map: &RescueMap,
                      ckpt: &mut Checkpointer<'_, '_, '_>,
                      pos: u64,
                      rescued: u64|
     -> Result<()> {
        if let Some(p) = progress {
            p.set_current_offset(pos);
            p.set_bytes_read(rescued.min(total));
            p.set_phase_done(rescued.min(total));
            if p.monitor_stopped() {
                let _ = ckpt.maybe_save(map, true);
                return Err(Error::Io(io::Error::other("stopped at the user's request")));
            }
        }
        Ok(())
    };
    let begin_phase = |name: &'static str| {
        if let Some(p) = progress {
            let _ = p.phase(name, name, total);
        }
    };

    // ---------------- Phase 0: Priority Pass ----------------
    if map.current_phase == "priority" {
        begin_phase("rescue_priority");
        if priority_ranges.is_empty() {
            map.current_phase = "copy".to_owned();
            map.current_pos = 0;
            map.current_status = BlockStatus::NonTried;
            ckpt.record_phase("priority", map)?;
        } else {
            let mut stopped = false;
            'prio: for pr in priority_ranges {
                let pending =
                    map.ranges_matching(pr.offset, pr.length, |s| s == BlockStatus::NonTried);
                for (sub_off, sub_len) in pending {
                    let sub_end = sub_off.saturating_add(sub_len);
                    let mut pos = sub_off;
                    while pos < sub_end {
                        let rem_len = sub_end - pos;
                        let step = take_budget(rem_len.min(cluster), processed);
                        if step == 0 {
                            budget_hit = true;
                            stopped = true;
                            map.current_pos = pos;
                            map.current_status = BlockStatus::NonTried;
                            break 'prio;
                        }
                        let take = step as usize;
                        map.current_pos = pos;
                        check_stop(map, &mut ckpt, pos, telemetry_rescued)?;
                        match source.read_at(pos, &mut buf[..take]) {
                            Ok(()) => {
                                out.seek(SeekFrom::Start(pos))?;
                                out.write_all(&buf[..take])?;
                                map.set_range(pos, step, BlockStatus::Finished);
                                map.current_status = BlockStatus::Finished;
                                telemetry_rescued = telemetry_rescued.saturating_add(step);
                            }
                            Err(e) if source.is_source_gone(&e) => {
                                return Err(gone_err(map, &mut ckpt, pos, &e));
                            }
                            Err(_) => {
                                map.set_range(pos, step, BlockStatus::NonTrimmed);
                                map.current_status = BlockStatus::NonTrimmed;
                            }
                        }
                        processed = processed.saturating_add(step);
                        ckpt.bytes_since = ckpt.bytes_since.saturating_add(step);
                        ckpt.maybe_save(map, false)?;
                        pos = pos.saturating_add(step);
                    }
                }
            }
            map.priority_ranges_rescued = priority_ranges
                .iter()
                .filter(|pr| map.is_fully_finished(pr.offset, pr.length))
                .count() as u64;
            if !stopped {
                map.passes_completed = map.passes_completed.saturating_add(1);
                map.current_phase = "copy".to_owned();
                map.current_pos = 0;
                map.current_status = BlockStatus::NonTried;
            }
            ckpt.record_phase("priority", map)?;
        }
    }

    // ---------------- Phase 1: Fast Copy with Exponential Skip ----------------
    if !budget_hit && map.current_phase == "copy" {
        begin_phase("rescue_copy");
        let mut current_skip = skip_init;
        let mut pos = map.current_pos.min(total);
        let mut stopped = false;

        // First forward pass from `pos` to `total`, skipping ahead on errors.
        while let Some(next) = map.first_matching(pos, total, |s| s == BlockStatus::NonTried) {
            let start = next.offset;
            let end = next.end();
            pos = start;
            while pos < end {
                let rem_len = end - pos;
                let step = take_budget(rem_len.min(cluster), processed);
                if step == 0 {
                    budget_hit = true;
                    stopped = true;
                    map.current_pos = pos;
                    map.current_status = BlockStatus::NonTried;
                    break;
                }
                let take = step as usize;
                map.current_pos = pos;
                check_stop(map, &mut ckpt, pos, telemetry_rescued)?;
                match source.read_at(pos, &mut buf[..take]) {
                    Ok(()) => {
                        out.seek(SeekFrom::Start(pos))?;
                        out.write_all(&buf[..take])?;
                        map.set_range(pos, step, BlockStatus::Finished);
                        map.current_status = BlockStatus::Finished;
                        telemetry_rescued = telemetry_rescued.saturating_add(step);
                        current_skip = skip_init;
                        pos = pos.saturating_add(step);
                    }
                    Err(e) if source.is_source_gone(&e) => {
                        return Err(gone_err(map, &mut ckpt, pos, &e));
                    }
                    Err(_) => {
                        map.set_range(pos, step, BlockStatus::NonTrimmed);
                        map.current_status = BlockStatus::NonTrimmed;
                        pos = pos.saturating_add(step).saturating_add(current_skip);
                        if skip_init > 0 {
                            current_skip = current_skip.saturating_mul(2).min(max_skip);
                        }
                    }
                }
                processed = processed.saturating_add(step);
                ckpt.bytes_since = ckpt.bytes_since.saturating_add(step);
                ckpt.maybe_save(map, false)?;
            }
            if stopped {
                break;
            }
        }

        // Sweep any `?` gaps left behind by skipping (including gaps before resume `current_pos`)
        // without skipping so every sector is at least attempted once.
        if !stopped {
            while let Some(gap) = map.first_matching(0, total, |s| s == BlockStatus::NonTried) {
                let mut gpos = gap.offset;
                let gend = gap.end();
                while gpos < gend {
                    let step = take_budget((gend - gpos).min(cluster), processed);
                    if step == 0 {
                        budget_hit = true;
                        stopped = true;
                        map.current_pos = gpos;
                        map.current_status = BlockStatus::NonTried;
                        break;
                    }
                    let take = step as usize;
                    map.current_pos = gpos;
                    check_stop(map, &mut ckpt, gpos, telemetry_rescued)?;
                    match source.read_at(gpos, &mut buf[..take]) {
                        Ok(()) => {
                            out.seek(SeekFrom::Start(gpos))?;
                            out.write_all(&buf[..take])?;
                            map.set_range(gpos, step, BlockStatus::Finished);
                            map.current_status = BlockStatus::Finished;
                            telemetry_rescued = telemetry_rescued.saturating_add(step);
                        }
                        Err(e) if source.is_source_gone(&e) => {
                            return Err(gone_err(map, &mut ckpt, gpos, &e));
                        }
                        Err(_) => {
                            map.set_range(gpos, step, BlockStatus::NonTrimmed);
                            map.current_status = BlockStatus::NonTrimmed;
                        }
                    }
                    processed = processed.saturating_add(step);
                    ckpt.bytes_since = ckpt.bytes_since.saturating_add(step);
                    ckpt.maybe_save(map, false)?;
                    gpos = gpos.saturating_add(step);
                }
                if stopped {
                    break;
                }
            }
        }

        if !stopped {
            map.passes_completed = map.passes_completed.saturating_add(1);
            map.current_phase = "trim".to_owned();
            map.current_pos = 0;
            map.current_status = BlockStatus::NonTrimmed;
            map.current_pass = 2;
        }
        ckpt.record_phase("copy", map)?;
    }

    // ---------------- Phase 2a: Trim Leading Edge (`*` -> `+` / `/`) ----------------
    if !budget_hit && map.current_phase == "trim" {
        begin_phase("rescue_trim");
        let mut stopped = false;
        while let Some(range) = map.first_matching(0, total, |s| s == BlockStatus::NonTrimmed) {
            let mut pos = range.offset;
            let end = range.end();
            while pos < end {
                let step = take_budget((end - pos).min(sector), processed);
                if step == 0 {
                    budget_hit = true;
                    stopped = true;
                    map.current_pos = pos;
                    map.current_status = BlockStatus::NonTrimmed;
                    break;
                }
                let take = step as usize;
                map.current_pos = pos;
                check_stop(map, &mut ckpt, pos, telemetry_rescued)?;
                match source.read_at(pos, &mut buf[..take]) {
                    Ok(()) => {
                        out.seek(SeekFrom::Start(pos))?;
                        out.write_all(&buf[..take])?;
                        map.set_range(pos, step, BlockStatus::Finished);
                        map.current_status = BlockStatus::Finished;
                        telemetry_rescued = telemetry_rescued.saturating_add(step);
                        processed = processed.saturating_add(step);
                        ckpt.bytes_since = ckpt.bytes_since.saturating_add(step);
                        ckpt.maybe_save(map, false)?;
                        pos = pos.saturating_add(step);
                    }
                    Err(e) if source.is_source_gone(&e) => {
                        return Err(gone_err(map, &mut ckpt, pos, &e));
                    }
                    Err(_) => {
                        // First bad sector at leading edge: transition this sector and the rest
                        // of the untrimmed block to NonScraped (`/`) for reverse scraping.
                        map.set_range(pos, end - pos, BlockStatus::NonScraped);
                        map.current_status = BlockStatus::NonScraped;
                        processed = processed.saturating_add(step);
                        ckpt.bytes_since = ckpt.bytes_since.saturating_add(step);
                        ckpt.maybe_save(map, false)?;
                        break;
                    }
                }
            }
            if stopped {
                break;
            }
        }
        if !stopped {
            map.passes_completed = map.passes_completed.saturating_add(1);
            map.current_phase = "scrape".to_owned();
            map.current_pos = total;
            map.current_status = BlockStatus::NonScraped;
        }
        ckpt.record_phase("trim", map)?;
    }

    // ---------------- Phase 2b: Reverse Scrape (`/` -> `+` / `-`) ----------------
    if !budget_hit && map.current_phase == "scrape" {
        begin_phase("rescue_scrape");
        let mut stopped = false;
        while let Some(range) = map.last_matching(0, total, |s| s == BlockStatus::NonScraped) {
            let start = range.offset;
            let mut end = range.end();
            while end > start {
                let raw_step = (end - start).min(sector);
                // Keep reverse sector reads aligned to sector boundaries when possible.
                let rem_align = end % sector;
                let ideal = if rem_align != 0 && rem_align <= raw_step {
                    rem_align
                } else {
                    raw_step
                };
                let step = take_budget(ideal, processed);
                if step == 0 {
                    budget_hit = true;
                    stopped = true;
                    map.current_pos = end;
                    map.current_status = BlockStatus::NonScraped;
                    break;
                }
                let pos = end - step;
                let take = step as usize;
                map.current_pos = pos;
                check_stop(map, &mut ckpt, pos, telemetry_rescued)?;
                match source.read_at(pos, &mut buf[..take]) {
                    Ok(()) => {
                        out.seek(SeekFrom::Start(pos))?;
                        out.write_all(&buf[..take])?;
                        map.set_range(pos, step, BlockStatus::Finished);
                        map.current_status = BlockStatus::Finished;
                        telemetry_rescued = telemetry_rescued.saturating_add(step);
                    }
                    Err(e) if source.is_source_gone(&e) => {
                        return Err(gone_err(map, &mut ckpt, pos, &e));
                    }
                    Err(_) => {
                        out.seek(SeekFrom::Start(pos))?;
                        out.write_all(&zeros[..take])?;
                        map.set_range(pos, step, BlockStatus::BadSector);
                        map.current_status = BlockStatus::BadSector;
                    }
                }
                processed = processed.saturating_add(step);
                ckpt.bytes_since = ckpt.bytes_since.saturating_add(step);
                ckpt.maybe_save(map, false)?;
                end = pos;
            }
            if stopped {
                break;
            }
        }
        if !stopped {
            map.passes_completed = map.passes_completed.saturating_add(1);
            if cfg.retries > 0 && map.retry_round < cfg.retries {
                map.current_phase = "retry".to_owned();
                map.current_pos = 0;
                map.current_status = BlockStatus::BadSector;
                map.current_pass = 3;
            } else {
                map.current_phase = "finished".to_owned();
                map.current_pos = total;
                map.current_status = BlockStatus::Finished;
            }
        }
        ckpt.record_phase("scrape", map)?;
    }

    // ---------------- Phase 3: Retry Pass (`-` / `/` -> `+` / `-`) ----------------
    if !budget_hit && map.current_phase == "retry" {
        begin_phase("rescue_retry");
        let mut stopped = false;
        while map.retry_round < cfg.retries {
            let targets = map.ranges_matching(0, total, |s| {
                matches!(s, BlockStatus::BadSector | BlockStatus::NonScraped)
            });
            if targets.is_empty() {
                map.retry_round = cfg.retries;
                break;
            }
            let mut pos_floor = map.current_pos;
            for (t_off, t_len) in targets {
                let t_end = t_off.saturating_add(t_len);
                if t_end <= pos_floor {
                    continue;
                }
                let mut pos = t_off.max(pos_floor);
                while pos < t_end {
                    let step = take_budget((t_end - pos).min(sector), processed);
                    if step == 0 {
                        budget_hit = true;
                        stopped = true;
                        map.current_pos = pos;
                        map.current_status = BlockStatus::BadSector;
                        break;
                    }
                    let take = step as usize;
                    map.current_pos = pos;
                    check_stop(map, &mut ckpt, pos, telemetry_rescued)?;
                    match source.read_at(pos, &mut buf[..take]) {
                        Ok(()) => {
                            out.seek(SeekFrom::Start(pos))?;
                            out.write_all(&buf[..take])?;
                            map.set_range(pos, step, BlockStatus::Finished);
                            map.current_status = BlockStatus::Finished;
                            telemetry_rescued = telemetry_rescued.saturating_add(step);
                        }
                        Err(e) if source.is_source_gone(&e) => {
                            return Err(gone_err(map, &mut ckpt, pos, &e));
                        }
                        Err(_) => {
                            out.seek(SeekFrom::Start(pos))?;
                            out.write_all(&zeros[..take])?;
                            map.set_range(pos, step, BlockStatus::BadSector);
                            map.current_status = BlockStatus::BadSector;
                        }
                    }
                    processed = processed.saturating_add(step);
                    ckpt.bytes_since = ckpt.bytes_since.saturating_add(step);
                    ckpt.maybe_save(map, false)?;
                    pos = pos.saturating_add(step);
                    pos_floor = pos;
                }
                if stopped {
                    break;
                }
            }
            if stopped {
                break;
            }
            map.retry_round = map.retry_round.saturating_add(1);
            map.current_pos = 0;
            map.passes_completed = map.passes_completed.saturating_add(1);
            ckpt.record_phase("retry", map)?;
        }
        if !stopped {
            map.current_phase = "finished".to_owned();
            map.current_pos = total;
            map.current_status = BlockStatus::Finished;
            ckpt.record_phase("finished", map)?;
        }
    }

    out.flush()?;
    let stats = map.stats();
    if let Some(p) = progress {
        p.set_bytes_read(stats.rescued_bytes);
        p.set_phase_done(stats.rescued_bytes);
    }
    let complete = map.current_phase == "finished" && stats.remaining_bytes == 0;
    Ok(EngineOutcome {
        rescued_bytes: stats.rescued_bytes,
        bad_bytes: stats.bad_bytes,
        non_tried_bytes: stats.non_tried_bytes,
        non_trimmed_bytes: stats.non_trimmed_bytes,
        non_scraped_bytes: stats.non_scraped_bytes,
        bad_areas: stats.bad_areas,
        passes_completed: map.passes_completed,
        priority_ranges_rescued: map.priority_ranges_rescued,
        bytes_processed_this_run: processed,
        phase: map.current_phase.clone(),
        complete,
        budget_exhausted: budget_hit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MockSource {
        data: Vec<u8>,
        sector: u32,
        permanent_bad: Vec<(u64, u64)>,
        transient_bad: Vec<(u64, u64, u32)>,
        attempts: Vec<(u64, u64)>,
    }

    impl MockSource {
        fn new(data: Vec<u8>, sector: u32) -> Self {
            Self {
                data,
                sector,
                permanent_bad: Vec::new(),
                transient_bad: Vec::new(),
                attempts: Vec::new(),
            }
        }
    }

    impl RescueSource for MockSource {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
        fn sector_size(&self) -> u32 {
            self.sector
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let end = offset + buf.len() as u64;
            self.attempts.push((offset, end));
            for &(bs, be) in &self.permanent_bad {
                if offset < be && end > bs {
                    return Err(io::Error::other("permanent bad sector"));
                }
            }
            for &mut (bs, be, ref mut rem) in &mut self.transient_bad {
                if offset < be && end > bs && *rem > 0 {
                    *rem -= 1;
                    return Err(io::Error::other("transient read error"));
                }
            }
            let src = self
                .data
                .get(offset as usize..end as usize)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "eof"))?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn transitions_mapfile_recovers_transients_and_zero_fills_permanent_bads() {
        let data: Vec<u8> = (0..(256 * 1024usize)).map(|i| (i * 13 + 7) as u8).collect();
        let mut src = MockSource::new(data.clone(), 512);
        // 4 permanent bad sectors in the middle of cluster 1 (64 KiB..128 KiB).
        let perm = (80 * 1024u64, 82 * 1024u64);
        src.permanent_bad.push(perm);
        // 2 transient sectors inside cluster 2 (fail during copy & trim/scrape, succeed on retry).
        let trans = (140 * 1024u64, 141 * 1024u64);
        src.transient_bad.push((trans.0, trans.1, 2));

        let mut map = RescueMap::new(data.len() as u64, 512);
        let mut out = Cursor::new(vec![0xAAu8; data.len()]);
        let cfg = EngineConfig {
            sector_size: 512,
            cluster_size: 64 * 1024,
            skip_size: 64 * 1024,
            max_skip: 256 * 1024,
            retries: 2,
            max_bytes: None,
            ..EngineConfig::default()
        };

        let mut seen_phases: Vec<(String, Vec<char>)> = Vec::new();
        let mut hook = |phase: &str, m: &RescueMap| {
            let mut chars: Vec<char> = m.ranges.iter().map(|r| r.status.as_char()).collect();
            chars.sort();
            chars.dedup();
            seen_phases.push((phase.to_owned(), chars));
        };

        let res = run_engine(
            &mut src,
            &mut out,
            &mut map,
            &[],
            &cfg,
            None,
            Some(&mut hook),
        )
        .unwrap();
        assert!(res.complete);
        assert_eq!(res.bad_bytes, 2048);
        assert_eq!(res.bad_areas, 1);
        assert_eq!(res.rescued_bytes, data.len() as u64 - 2048);

        // Verify exact phase transitions included '*', '/', '-', '+'.
        assert!(
            seen_phases
                .iter()
                .any(|(p, cs)| p == "copy" && cs.contains(&'*')),
            "expected '*' after copy phase: {seen_phases:?}"
        );
        assert!(
            seen_phases
                .iter()
                .any(|(p, cs)| p == "trim" && cs.contains(&'/')),
            "expected '/' after trim phase: {seen_phases:?}"
        );
        assert!(
            seen_phases
                .iter()
                .any(|(p, cs)| p == "scrape" && cs.contains(&'-') && cs.contains(&'+')),
            "expected '-' and '+' after scrape phase: {seen_phases:?}"
        );

        let image = out.into_inner();
        for (i, (&got, &want)) in image.iter().zip(data.iter()).enumerate() {
            let off = i as u64;
            if off >= perm.0 && off < perm.1 {
                assert_eq!(got, 0, "permanent bad sector at {off} must be zero-filled");
            } else {
                assert_eq!(got, want, "byte mismatch at {off}");
            }
        }
    }

    #[test]
    fn resume_never_rereads_finished_sectors() {
        let data: Vec<u8> = (0..(256 * 1024usize)).map(|i| (i ^ 0x5A) as u8).collect();
        let mut src = MockSource::new(data.clone(), 512);
        let mut map = RescueMap::new(data.len() as u64, 512);
        let mut out = Cursor::new(vec![0u8; data.len()]);

        let cfg1 = EngineConfig {
            sector_size: 512,
            cluster_size: 32 * 1024,
            max_bytes: Some(128 * 1024),
            ..EngineConfig::default()
        };
        let r1 = run_engine(&mut src, &mut out, &mut map, &[], &cfg1, None, None).unwrap();
        assert!(!r1.complete);
        assert!(r1.budget_exhausted);
        assert_eq!(r1.rescued_bytes, 128 * 1024);

        // Snapshot which intervals were already Finished ('+').
        let finished_before =
            map.ranges_matching(0, data.len() as u64, |s| s == BlockStatus::Finished);
        src.attempts.clear();

        let cfg2 = EngineConfig {
            sector_size: 512,
            cluster_size: 32 * 1024,
            max_bytes: None,
            ..EngineConfig::default()
        };
        let r2 = run_engine(&mut src, &mut out, &mut map, &[], &cfg2, None, None).unwrap();
        assert!(r2.complete);
        for &(a_start, a_end) in &src.attempts {
            for &(f_start, f_len) in &finished_before {
                let f_end = f_start + f_len;
                assert!(
                    a_end <= f_start || a_start >= f_end,
                    "re-read finished bytes [{f_start}, {f_end}) via [{a_start}, {a_end})"
                );
            }
        }
        assert_eq!(out.into_inner(), data);
    }

    #[test]
    fn source_gone_stops_without_marking_bad_sectors() {
        struct UnplugSource {
            left: u32,
        }
        impl RescueSource for UnplugSource {
            fn len(&self) -> u64 {
                128 * 1024
            }
            fn sector_size(&self) -> u32 {
                512
            }
            fn read_at(&mut self, _offset: u64, buf: &mut [u8]) -> io::Result<()> {
                if self.left == 0 {
                    return Err(io::Error::other("device disconnected"));
                }
                self.left -= 1;
                buf.fill(0x42);
                Ok(())
            }
            fn is_source_gone(&self, _err: &io::Error) -> bool {
                self.left == 0
            }
        }
        let mut src = UnplugSource { left: 1 };
        let mut map = RescueMap::new(128 * 1024, 512);
        let mut out = Cursor::new(vec![0u8; 128 * 1024]);
        let cfg = EngineConfig {
            cluster_size: 32 * 1024,
            ..EngineConfig::default()
        };
        let err = run_engine(&mut src, &mut out, &mut map, &[], &cfg, None, None).unwrap_err();
        assert_eq!(err.key(), "SOURCE_GONE");
        assert_eq!(map.stats().bad_bytes, 0);
        assert_eq!(map.stats().rescued_bytes, 32 * 1024);
    }
}
