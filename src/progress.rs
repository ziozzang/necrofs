//! Progress counters, real-time throughput telemetry, sparklines, and pause/stop control.
//! Scoped to one command; piped human output is rate limited across phases.
//! The terminal screen reads the same counters through a Monitor, which can also pause or stop work.
use crate::{error::Result, fs_ext::recovery::Candidate, safety::reader::BlockReader};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io::{self, IsTerminal, Write},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    time::{Duration, Instant},
};

/// Unicode block glyphs used for real-time speed sparklines (low to high).
pub(crate) const SPARK_CHARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
/// Placeholder glyph rendered for idle or unsampled sparkline buckets.
pub(crate) const SPARK_IDLE: char = '·';
/// Sliding sample window for responsive live read speed.
pub(crate) const RATE_WINDOW: Duration = Duration::from_secs(2);
/// Sliding sample window for smoothed remaining-time (ETA) estimation.
pub(crate) const ETA_WINDOW: Duration = Duration::from_secs(6);
/// Sampling interval for each rolling sparkline bucket.
pub(crate) const SPARK_BUCKET_INTERVAL: Duration = Duration::from_millis(500);
/// Maximum number of rolling sparkline buckets retained.
pub(crate) const SPARK_MAX_BUCKETS: usize = 16;
/// Zero-throughput duration after which an unpaused transfer is flagged as stalled.
pub(crate) const STALL_AFTER: Duration = Duration::from_secs(3);

/// Immutable snapshot of live read-speed, sparkline, elapsed time, and ETA telemetry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TelemetrySnapshot {
    pub bytes_read: u64,
    pub total_bytes: u64,
    pub current_offset: u64,
    pub block_size: u32,
    pub current_block: u64,
    pub total_blocks: u64,
    pub rate_bps: u64,
    pub eta_rate_bps: u64,
    pub elapsed_secs: u64,
    pub eta_secs: Option<u64>,
    pub percent: f64,
    pub stalled: bool,
    pub paused: bool,
    pub spark_buckets: Vec<u64>,
}

impl TelemetrySnapshot {
    /// Render up to `width` rolling buckets as Unicode sparkline glyphs auto-scaled to recent peak.
    pub(crate) fn sparkline(&self, width: usize) -> String {
        if width == 0 {
            return String::new();
        }
        let take = self.spark_buckets.len().min(width);
        let slice = &self.spark_buckets[self.spark_buckets.len() - take..];
        let peak = slice.iter().copied().max().unwrap_or(0);
        let mut out = String::with_capacity(width * 3);
        for _ in 0..(width - take) {
            out.push(SPARK_IDLE);
        }
        for &rate in slice {
            if rate == 0 || peak == 0 {
                out.push(SPARK_IDLE);
            } else {
                let idx = (((u128::from(rate) * SPARK_CHARS.len() as u128).saturating_sub(1))
                    / u128::from(peak))
                .min((SPARK_CHARS.len() - 1) as u128) as usize;
                out.push(SPARK_CHARS[idx]);
            }
        }
        out
    }
}

/// Format a duration compactly (`0s`, `45s`, `3m12s`, `1h24m`, `2d03h`, `>99d`).
pub(crate) fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs < 100 * 86_400 {
        format!("{}d{:02}h", secs / 86_400, (secs % 86_400) / 3600)
    } else {
        ">99d".to_owned()
    }
}

/// Format an optional ETA duration (`--` when unknown).
pub(crate) fn format_eta(eta_secs: Option<u64>) -> String {
    eta_secs.map_or_else(|| "--".to_owned(), format_duration)
}

/// Format a block or sector size compactly (`512B`, `4K`, `64K`, `1M`).
pub(crate) fn format_block_size(block_size: u32) -> String {
    let bs = if block_size == 0 { 512 } else { block_size };
    if bs >= 1 << 20 && bs.is_multiple_of(1 << 20) {
        format!("{}M", bs >> 20)
    } else if bs >= 1024 && bs.is_multiple_of(1024) {
        format!("{}K", bs >> 10)
    } else {
        format!("{bs}B")
    }
}

/// Format a block number compactly for narrow terminals (`999`, `12.3k`, `1.5M`, `2.0G`).
pub(crate) fn format_block_count(n: u64) -> String {
    if n < 1_000 {
        format!("{n}")
    } else if n < 1_000_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else if n < 1_000_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else {
        format!("{:.1}G", n as f64 / 1_000_000_000.0)
    }
}

/// Format a block number with comma thousands separators (`12,345`).
pub(crate) fn format_block_grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Format throughput in binary byte units (`B/s`, `KiB/s`, `MiB/s`, `GiB/s`).
pub(crate) fn format_rate(bps: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    if bps < 1024 {
        format!("{bps} B/s")
    } else if (bps as f64) < MIB {
        format!("{:.1} KiB/s", bps as f64 / KIB)
    } else if (bps as f64) < GIB {
        format!("{:.1} MiB/s", bps as f64 / MIB)
    } else {
        format!("{:.1} GiB/s", bps as f64 / GIB)
    }
}

/// Render a Unicode block progress bar of fixed character width.
pub(crate) fn render_bar(percent: f64, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let clamped = percent.clamp(0.0, 100.0);
    let filled = ((clamped / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let mut out = String::with_capacity(width * 3);
    for _ in 0..filled {
        out.push('█');
    }
    for _ in filled..width {
        out.push('░');
    }
    out
}

/// Rolling read-speed, sparkline, stall, and ETA tracker. Pure std, no threads or I/O.
pub(crate) struct Telemetry {
    started_at: Instant,
    paused_total: Duration,
    paused_since: Option<Instant>,
    samples: VecDeque<(Instant, u64)>,
    spark: VecDeque<u64>,
    last_bucket_at: Instant,
    last_bucket_bytes: u64,
    last_progress_at: Instant,
    last_bytes: u64,
    total_bytes: u64,
    current_offset: u64,
    block_size: u32,
}

impl Telemetry {
    pub(crate) fn new(total_bytes: u64) -> Self {
        Self::new_at(total_bytes, Instant::now())
    }

    pub(crate) fn new_at(total_bytes: u64, now: Instant) -> Self {
        let mut samples = VecDeque::with_capacity(64);
        samples.push_back((now, 0));
        Self {
            started_at: now,
            paused_total: Duration::ZERO,
            paused_since: None,
            samples,
            spark: VecDeque::with_capacity(SPARK_MAX_BUCKETS),
            last_bucket_at: now,
            last_bucket_bytes: 0,
            last_progress_at: now,
            last_bytes: 0,
            total_bytes,
            current_offset: 0,
            block_size: 512,
        }
    }

    pub(crate) fn set_total(&mut self, total_bytes: u64) {
        self.total_bytes = total_bytes;
    }

    pub(crate) fn set_block_size(&mut self, block_size: u32) {
        if block_size > 0 {
            self.block_size = block_size;
        }
    }

    pub(crate) fn record_with_position(
        &mut self,
        bytes_read: u64,
        total_bytes: u64,
        current_offset: u64,
        block_size: u32,
    ) {
        self.record_with_position_at(
            bytes_read,
            total_bytes,
            current_offset,
            block_size,
            Instant::now(),
        );
    }

    pub(crate) fn record_with_position_at(
        &mut self,
        bytes_read: u64,
        total_bytes: u64,
        current_offset: u64,
        block_size: u32,
        now: Instant,
    ) {
        self.current_offset = current_offset;
        if block_size > 0 {
            self.block_size = block_size;
        }
        self.record_at(bytes_read, total_bytes, now);
    }

    pub(crate) fn set_paused(&mut self, paused: bool) {
        self.set_paused_at(paused, Instant::now());
    }

    pub(crate) fn set_paused_at(&mut self, paused: bool, now: Instant) {
        match (self.paused_since, paused) {
            (None, true) => {
                self.paused_since = Some(now);
            }
            (Some(since), false) => {
                self.paused_total = self
                    .paused_total
                    .saturating_add(now.saturating_duration_since(since));
                self.paused_since = None;
                self.last_progress_at = now;
                self.last_bucket_at = now;
                self.last_bucket_bytes = self.last_bytes;
                // Re-anchor sliding rate window at current counter so pause gap does not drag speed to zero.
                self.samples.clear();
                self.samples.push_back((now, self.last_bytes));
            }
            _ => {}
        }
    }

    pub(crate) fn record_at(&mut self, bytes_read: u64, total_bytes: u64, now: Instant) {
        if total_bytes > 0 {
            self.total_bytes = total_bytes;
        }
        if bytes_read < self.last_bytes {
            // Counter reset (e.g. a new job reused this tracker).
            self.samples.clear();
            self.samples.push_back((now, bytes_read));
            self.last_bytes = bytes_read;
            self.last_bucket_bytes = bytes_read;
            self.last_bucket_at = now;
            self.last_progress_at = now;
            return;
        }
        if self.paused_since.is_some() {
            self.last_bytes = bytes_read;
            self.last_bucket_bytes = bytes_read;
            return;
        }
        if bytes_read > self.last_bytes {
            self.last_progress_at = now;
        }
        self.last_bytes = bytes_read;
        if let Some(back) = self.samples.back_mut()
            && back.0 == now
        {
            back.1 = bytes_read;
        } else {
            self.samples.push_back((now, bytes_read));
        }
        while self.samples.len() > 2
            && now.saturating_duration_since(self.samples[1].0) > ETA_WINDOW
        {
            self.samples.pop_front();
        }
        let elapsed = now.saturating_duration_since(self.last_bucket_at);
        if elapsed >= SPARK_BUCKET_INTERVAL {
            let step_nanos = SPARK_BUCKET_INTERVAL.as_nanos();
            let count = (elapsed.as_nanos() / step_nanos).min(SPARK_MAX_BUCKETS as u128) as usize;
            let delta = bytes_read.saturating_sub(self.last_bucket_bytes);
            if delta == 0 {
                for _ in 0..count {
                    self.push_spark(0);
                }
            } else {
                let rate = (delta as f64 / elapsed.as_secs_f64()) as u64;
                for _ in 0..count {
                    self.push_spark(rate);
                }
            }
            if count < SPARK_MAX_BUCKETS {
                let advance = SPARK_BUCKET_INTERVAL
                    .checked_mul(count as u32)
                    .unwrap_or(elapsed);
                self.last_bucket_at = self.last_bucket_at.checked_add(advance).unwrap_or(now);
            } else {
                self.last_bucket_at = now;
            }
            self.last_bucket_bytes = bytes_read;
        }
    }

    fn push_spark(&mut self, bps: u64) {
        if self.spark.len() == SPARK_MAX_BUCKETS {
            self.spark.pop_front();
        }
        self.spark.push_back(bps);
    }

    fn active_elapsed(&self, now: Instant) -> Duration {
        let total = now.saturating_duration_since(self.started_at);
        let current_pause = self
            .paused_since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
        total
            .saturating_sub(self.paused_total)
            .saturating_sub(current_pause)
    }

    fn window_rate(&self, now: Instant, window: Duration) -> u64 {
        let Some(&(end_t, end_b)) = self.samples.back() else {
            return 0;
        };
        if self.samples.len() < 2 {
            return 0;
        }
        // Pick the earliest sample within `window` (or the anchor just before the window edge).
        let start = self
            .samples
            .iter()
            .find(|&&(t, _)| now.saturating_duration_since(t) <= window)
            .or_else(|| self.samples.front())
            .copied();
        let Some((start_t, start_b)) = start else {
            return 0;
        };
        let dt = end_t.saturating_duration_since(start_t);
        if dt < Duration::from_millis(1) {
            return 0;
        }
        (end_b.saturating_sub(start_b) as f64 / dt.as_secs_f64()) as u64
    }

    pub(crate) fn snapshot(&self) -> TelemetrySnapshot {
        self.snapshot_at(Instant::now())
    }

    pub(crate) fn snapshot_at(&self, now: Instant) -> TelemetrySnapshot {
        let paused = self.paused_since.is_some();
        let rate_bps = if paused {
            0
        } else {
            self.window_rate(now, RATE_WINDOW)
        };
        let eta_rate_bps = if paused {
            0
        } else {
            self.window_rate(now, ETA_WINDOW)
        };
        let elapsed_secs = self.active_elapsed(now).as_secs();
        let percent = if self.total_bytes > 0 {
            ((self.last_bytes as f64 * 100.0) / self.total_bytes as f64).min(100.0)
        } else {
            0.0
        };
        let eta_secs = if self.total_bytes > 0 && eta_rate_bps > 0 {
            let remaining = self.total_bytes.saturating_sub(self.last_bytes);
            if remaining == 0 {
                Some(0)
            } else {
                Some((remaining as f64 / eta_rate_bps as f64).ceil() as u64)
            }
        } else {
            None
        };
        let stalled = !paused
            && (self.total_bytes == 0 || self.last_bytes < self.total_bytes)
            && now.saturating_duration_since(self.last_progress_at) >= STALL_AFTER
            && rate_bps == 0;
        let effective_bs = if self.block_size == 0 {
            512
        } else {
            self.block_size
        };
        let bs_u64 = u64::from(effective_bs);
        let current_block = self.current_offset / bs_u64;
        let total_blocks = self.total_bytes / bs_u64;
        TelemetrySnapshot {
            bytes_read: self.last_bytes,
            total_bytes: self.total_bytes,
            current_offset: self.current_offset,
            block_size: effective_bs,
            current_block,
            total_blocks,
            rate_bps,
            eta_rate_bps,
            elapsed_secs,
            eta_secs,
            percent,
            stalled,
            paused,
            spark_buckets: self.spark.iter().copied().collect(),
        }
    }
}

/// Format a compact, width-bounded CLI stderr progress line with bar, speed, sparkline, elapsed, and ETA.
pub(crate) fn format_cli_line(
    label: &str,
    snap: &TelemetrySnapshot,
    phase_pct: f64,
    width: usize,
) -> String {
    let pct = phase_pct.clamp(0.0, 100.0);
    let pct_int = pct.round() as u64;
    let rate = format_rate(snap.rate_bps);
    let elapsed = format_duration(snap.elapsed_secs);
    let eta = format_eta(snap.eta_secs);
    let bs = format_block_size(snap.block_size);
    let (bar_w, spark_w, blocks) = if width >= 110 {
        (
            16,
            14,
            format!(
                "blk {}/{} ({bs})",
                format_block_grouped(snap.current_block),
                format_block_grouped(snap.total_blocks),
            ),
        )
    } else if width >= 78 {
        (
            8,
            8,
            format!(
                "{}/{}({bs})",
                format_block_count(snap.current_block),
                format_block_count(snap.total_blocks),
            ),
        )
    } else {
        (
            6,
            6,
            format!(
                "{}/{}({bs})",
                format_block_count(snap.current_block),
                format_block_count(snap.total_blocks),
            ),
        )
    };
    let bar = render_bar(pct, bar_w);
    let spark = snap.sparkline(spark_w);
    let state = if snap.paused {
        " PAUSED"
    } else if snap.stalled {
        " STALL"
    } else {
        ""
    };
    if label.is_empty() {
        format!("[{bar}] {pct_int:3}% {rate} {spark} {blocks} {elapsed}/ETA {eta}{state}")
    } else {
        format!("{label} [{bar}] {pct_int:3}% {rate} {spark} {blocks} {elapsed}/ETA {eta}{state}")
    }
}

/// Counters and pause/stop gate shared by one background job and the screen that displays it.
pub(crate) struct Monitor {
    stop: AtomicBool,
    paused: AtomicBool,
    pause_lock: Mutex<()>,
    pause_cv: Condvar,
    done: AtomicU64,
    bytes: AtomicU64,
    bytes_read: Arc<AtomicU64>,
    current_offset: Arc<AtomicU64>,
    block_size: Arc<AtomicU32>,
    total_bytes: AtomicU64,
    found: AtomicU64,
    unreadable: AtomicU64,
    phases: Mutex<Vec<Started>>,
    /// Stop when this phase begins, to interrupt work at a known place.
    #[cfg(test)]
    pub(crate) stop_at: Mutex<Option<&'static str>>,
}

impl Default for Monitor {
    fn default() -> Self {
        Self {
            stop: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            pause_lock: Mutex::new(()),
            pause_cv: Condvar::new(),
            done: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            bytes_read: Arc::new(AtomicU64::new(0)),
            current_offset: Arc::new(AtomicU64::new(0)),
            block_size: Arc::new(AtomicU32::new(512)),
            total_bytes: AtomicU64::new(0),
            found: AtomicU64::new(0),
            unreadable: AtomicU64::new(0),
            phases: Mutex::new(Vec::new()),
            #[cfg(test)]
            stop_at: Mutex::new(None),
        }
    }
}

/// A phase that has begun. Its counter belongs to the monitor while it is the last one.
#[derive(Clone, Copy)]
pub(crate) struct Started {
    pub name: &'static str,
    pub total: u64,
    pub at: Instant,
}

/// Counter values read together for one frame.
pub(crate) struct Reading {
    pub phases: Vec<Started>,
    pub done: u64,
    pub bytes: u64,
    pub bytes_read: u64,
    pub current_offset: u64,
    pub block_size: u32,
    pub total_bytes: u64,
    pub paused: bool,
    pub found: u64,
    pub unreadable: u64,
}

impl Monitor {
    /// Ask the job to stop at its next counter update or output block.
    /// Also wakes any thread currently parked in `wait_if_paused()`.
    pub(crate) fn stop(&self) {
        self.stop.store(true, Release);
        let _guard = self
            .pause_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.pause_cv.notify_all();
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stop.load(Acquire)
    }

    /// Pause or resume the background job without busy-spinning.
    pub(crate) fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Release);
        if !paused {
            let _guard = self
                .pause_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.pause_cv.notify_all();
        }
    }

    #[cfg(test)]
    pub(crate) fn is_paused(&self) -> bool {
        self.paused.load(Acquire)
    }

    /// Block efficiently on a condition variable while paused, waking immediately on resume or stop.
    pub(crate) fn wait_if_paused(&self) {
        if !self.paused.load(Acquire) || self.stop.load(Acquire) {
            return;
        }
        let mut guard = self
            .pause_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while self.paused.load(Acquire) && !self.stop.load(Acquire) {
            guard = self
                .pause_cv
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(crate) fn bytes_read_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bytes_read)
    }

    pub(crate) fn current_offset_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.current_offset)
    }

    pub(crate) fn block_size_counter(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.block_size)
    }

    pub(crate) fn set_block_size(&self, block_size: u32) {
        if block_size > 0 {
            self.block_size.store(block_size, Relaxed);
        }
    }

    pub(crate) fn set_total_bytes(&self, total: u64) {
        self.total_bytes.store(total, Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn set_found(&self, count: u64) {
        self.found.store(count, Relaxed);
    }

    pub(crate) fn read(&self) -> Reading {
        let phases = self.phases.lock().unwrap_or_else(PoisonError::into_inner);
        Reading {
            phases: phases.clone(),
            done: self.done.load(Relaxed),
            bytes: self.bytes.load(Relaxed),
            bytes_read: self.bytes_read.load(Relaxed),
            current_offset: self.current_offset.load(Relaxed),
            block_size: self.block_size.load(Relaxed),
            total_bytes: self.total_bytes.load(Relaxed),
            paused: self.paused.load(Acquire),
            found: self.found.load(Relaxed),
            unreadable: self.unreadable.load(Relaxed),
        }
    }

    fn begin(&self, name: &'static str, total: u64) {
        let mut phases = self.phases.lock().unwrap_or_else(PoisonError::into_inner);
        phases.push(Started {
            name,
            total,
            at: Instant::now(),
        });
        self.done.store(0, Relaxed);
        #[cfg(test)]
        if *self.stop_at.lock().unwrap() == Some(name) {
            self.stop();
        }
    }

    fn check(&self) -> io::Result<()> {
        self.wait_if_paused();
        if self.stopped() {
            // Not ErrorKind::Interrupted, which std::io would retry.
            return Err(io::Error::other("stopped at the user's request"));
        }
        Ok(())
    }
}

/// Passes bytes through unchanged. Under a monitor it counts them and honors pause/stop requests.
pub(crate) struct Watched<'a, W> {
    monitor: Option<&'a Monitor>,
    inner: W,
}

impl<W: Write> Write for Watched<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(monitor) = self.monitor {
            monitor.check()?;
            monitor.bytes.fetch_add(bytes.len() as u64, Relaxed);
        }
        self.inner.write_all(bytes)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

type CandidateSink = Arc<Mutex<dyn FnMut(&Candidate) + Send>>;
type FlushHook = Arc<Mutex<dyn FnMut() + Send>>;
type StopFilter = Arc<dyn Fn(&Candidate) -> bool + Send + Sync>;

pub(crate) struct Progress {
    agent: bool,
    stream: bool,
    terminal: bool,
    last_human: Cell<Option<Instant>>,
    line_open: Cell<bool>,
    monitor: Option<Arc<Monitor>>,
    bytes_read: Arc<AtomicU64>,
    current_offset: Arc<AtomicU64>,
    block_size: Arc<AtomicU32>,
    total_bytes: Arc<AtomicU64>,
    found_count: AtomicU64,
    stop_after: AtomicUsize,
    matched_count: AtomicUsize,
    stopped_early: AtomicBool,
    stop_filter: Option<StopFilter>,
    telemetry: RefCell<Telemetry>,
    candidate_sink: Option<CandidateSink>,
    flush_hook: Option<FlushHook>,
}

impl Progress {
    pub(crate) fn new(agent: bool) -> Self {
        Self {
            agent,
            stream: false,
            terminal: io::stderr().is_terminal(),
            last_human: Cell::new(None),
            line_open: Cell::new(false),
            monitor: None,
            bytes_read: Arc::new(AtomicU64::new(0)),
            current_offset: Arc::new(AtomicU64::new(0)),
            block_size: Arc::new(AtomicU32::new(512)),
            total_bytes: Arc::new(AtomicU64::new(0)),
            found_count: AtomicU64::new(0),
            stop_after: AtomicUsize::new(0),
            matched_count: AtomicUsize::new(0),
            stopped_early: AtomicBool::new(false),
            stop_filter: None,
            telemetry: RefCell::new(Telemetry::new(0)),
            candidate_sink: None,
            flush_hook: None,
        }
    }

    /// Create a CLI progress reporter matching `output` (enabling NDJSON streaming when requested).
    pub(crate) fn from_output(output: crate::agent::Output) -> Self {
        let mut p = Self::new(output.agent);
        p.stream = output.stream;
        if let Some(limit) = output.stop_after {
            p.set_stop_after(limit);
        }
        p
    }

    /// Report to the terminal screen only. Nothing is printed.
    pub(crate) fn monitored(monitor: Arc<Monitor>) -> Self {
        let bytes_read = monitor.bytes_read_counter();
        let current_offset = monitor.current_offset_counter();
        let block_size = monitor.block_size_counter();
        let total = monitor.total_bytes.load(Relaxed);
        Self {
            agent: false,
            stream: false,
            terminal: false,
            last_human: Cell::new(None),
            line_open: Cell::new(false),
            monitor: Some(monitor),
            bytes_read,
            current_offset,
            block_size,
            total_bytes: Arc::new(AtomicU64::new(total)),
            found_count: AtomicU64::new(0),
            stop_after: AtomicUsize::new(0),
            matched_count: AtomicUsize::new(0),
            stopped_early: AtomicBool::new(false),
            stop_filter: None,
            telemetry: RefCell::new(Telemetry::new(total)),
            candidate_sink: None,
            flush_hook: None,
        }
    }

    pub(crate) fn is_streaming(&self) -> bool {
        self.stream
    }

    /// Stop cleanly once `limit` candidates have been emitted (0 disables the limit).
    pub(crate) fn set_stop_after(&mut self, limit: usize) {
        self.stop_after.store(limit, Release);
    }

    /// Stop cleanly once `limit` candidates accepted by `filter` have been emitted.
    pub(crate) fn set_stop_after_with_filter(
        &mut self,
        limit: usize,
        filter: impl Fn(&Candidate) -> bool + Send + Sync + 'static,
    ) {
        self.stop_after.store(limit, Release);
        self.stop_filter = Some(Arc::new(filter));
    }

    /// Configured `--stop-after` cap, if any.
    pub(crate) fn stop_after(&self) -> Option<usize> {
        let n = self.stop_after.load(Acquire);
        (n > 0).then_some(n)
    }

    /// True once `--stop-after` has been reached and scanning should stop cleanly.
    pub(crate) fn should_stop(&self) -> bool {
        self.stopped_early.load(Acquire)
    }

    /// True if scanning stopped early due to `--stop-after`.
    pub(crate) fn stopped_early(&self) -> bool {
        self.stopped_early.load(Acquire)
    }

    /// Attach a callback invoked immediately as each candidate is discovered.
    pub(crate) fn set_candidate_sink(&mut self, sink: impl FnMut(&Candidate) + Send + 'static) {
        self.candidate_sink = Some(Arc::new(Mutex::new(sink)));
    }

    /// Attach a flush hook invoked at phase boundaries and scan completion.
    pub(crate) fn set_flush_hook(&mut self, hook: impl FnMut() + Send + 'static) {
        self.flush_hook = Some(Arc::new(Mutex::new(hook)));
    }

    /// Emit a single discovered candidate to any live streaming sink (NDJSON or TUI batcher).
    pub(crate) fn emit_candidate(&self, c: &Candidate) {
        let limit = self.stop_after.load(Acquire);
        let matches = self.stop_filter.as_ref().is_none_or(|f| f(c));
        if matches {
            let prev = self.matched_count.fetch_add(1, Relaxed);
            if limit > 0 && prev >= limit {
                self.stopped_early.store(true, Release);
                return;
            }
            if limit > 0 && prev + 1 >= limit {
                self.stopped_early.store(true, Release);
            }
        }
        self.found_count.fetch_add(1, Relaxed);
        if let Some(monitor) = &self.monitor {
            monitor.found.fetch_add(1, Relaxed);
        }
        if let Some(sink) = &self.candidate_sink {
            let mut f = sink.lock().unwrap_or_else(PoisonError::into_inner);
            f(c);
        }
    }

    /// Flush any buffered candidates waiting in the streaming sink.
    pub(crate) fn flush_candidates(&self) {
        if let Some(hook) = &self.flush_hook {
            let mut f = hook.lock().unwrap_or_else(PoisonError::into_inner);
            f();
        }
    }

    /// Attach this progress tracker's atomic `bytes_read` and `current_offset` counters to a `BlockReader`.
    pub(crate) fn attach_reader(&self, reader: &mut BlockReader) {
        reader.set_read_counter(Some(Arc::clone(&self.bytes_read)));
        reader.set_offset_counter(Some(Arc::clone(&self.current_offset)));
        if self.total_bytes() == 0 && reader.length > 0 {
            self.set_total_bytes(reader.length);
        }
        let sector = reader.sector_size();
        if self.block_size.load(Relaxed) == 512 && sector > 0 {
            self.set_block_size(sector);
        }
    }

    pub(crate) fn set_block_size(&self, block_size: u32) {
        if block_size > 0 {
            self.block_size.store(block_size, Relaxed);
            if let Some(monitor) = &self.monitor {
                monitor.set_block_size(block_size);
            }
            self.telemetry.borrow_mut().set_block_size(block_size);
        }
    }

    pub(crate) fn set_current_offset(&self, offset: u64) {
        self.current_offset.store(offset, Relaxed);
    }

    pub(crate) fn current_offset(&self) -> u64 {
        self.current_offset.load(Relaxed)
    }

    pub(crate) fn block_size(&self) -> u32 {
        let bs = self.block_size.load(Relaxed);
        if bs == 0 { 512 } else { bs }
    }

    pub(crate) fn set_total_bytes(&self, total: u64) {
        self.total_bytes.store(total, Relaxed);
        if let Some(monitor) = &self.monitor {
            monitor.set_total_bytes(total);
        }
        self.telemetry.borrow_mut().set_total(total);
    }

    pub(crate) fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Relaxed)
    }

    pub(crate) fn set_bytes_read(&self, bytes: u64) {
        self.bytes_read.store(bytes, Relaxed);
    }

    /// True if the attached screen monitor requested a stop.
    pub(crate) fn monitor_stopped(&self) -> bool {
        self.monitor.as_ref().is_some_and(|m| m.stopped())
    }

    /// Update the monitor's completed byte counter (for non-phase-counter jobs like rescue).
    pub(crate) fn set_phase_done(&self, done: u64) {
        if let Some(monitor) = &self.monitor {
            monitor.done.store(done, Relaxed);
        }
    }

    pub(crate) fn total_bytes(&self) -> u64 {
        if let Some(monitor) = &self.monitor {
            let m = monitor.total_bytes.load(Relaxed);
            if m > 0 {
                return m;
            }
        }
        self.total_bytes.load(Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_paused(&self, paused: bool) {
        if let Some(monitor) = &self.monitor {
            monitor.set_paused(paused);
        }
        self.telemetry.borrow_mut().set_paused(paused);
    }

    #[cfg(test)]
    pub(crate) fn wait_if_paused(&self) {
        if let Some(monitor) = &self.monitor {
            monitor.wait_if_paused();
        }
    }

    /// Sample live telemetry (`bytes_read`, `total_bytes`, block position/size, rate, sparkline, elapsed, ETA).
    pub(crate) fn telemetry_snapshot(&self) -> TelemetrySnapshot {
        let mut tel = self.telemetry.borrow_mut();
        tel.record_with_position(
            self.bytes_read(),
            self.total_bytes(),
            self.current_offset(),
            self.block_size(),
        );
        tel.snapshot()
    }

    /// Tell the screen how many candidates are known so far.
    pub(crate) fn found(&self, count: usize) {
        self.found_count.store(count as u64, Relaxed);
        if let Some(monitor) = &self.monitor {
            monitor.found.store(count as u64, Relaxed);
        }
    }

    /// Tell the screen how many source ranges could not be read so far.
    pub(crate) fn unreadable(&self, ranges: usize) {
        if let Some(monitor) = &self.monitor {
            monitor.unreadable.store(ranges as u64, Relaxed);
        }
    }

    pub(crate) fn watch<W: Write>(&self, inner: W) -> Watched<'_, W> {
        Watched {
            monitor: self.monitor.as_deref(),
            inner,
        }
    }

    pub(crate) fn phase(
        &self,
        name: &'static str,
        label: &'static str,
        total: u64,
    ) -> Result<Phase<'_>> {
        if let Some(monitor) = &self.monitor {
            monitor.begin(name, total);
        }
        let mut phase = Phase {
            output: self,
            name,
            label,
            total,
            last: None,
            done: 0,
        };
        phase.set(0)?;
        Ok(phase)
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.line_open.get() {
            let _ = writeln!(io::stderr().lock());
        }
    }
}

pub(crate) struct Phase<'a> {
    output: &'a Progress,
    name: &'static str,
    label: &'static str,
    total: u64,
    last: Option<(u64, Instant)>,
    done: u64,
}

impl Phase<'_> {
    pub(crate) fn watch<W: Write>(&self, inner: W) -> Watched<'_, W> {
        self.output.watch(inner)
    }

    pub(crate) fn advance(&mut self) -> Result<()> {
        self.set(self.done + 1)
    }

    pub(crate) fn set(&mut self, done: u64) -> Result<()> {
        self.done = done;
        let p = self.output;
        if let Some(monitor) = &p.monitor {
            monitor.done.store(done, Relaxed);
            monitor.check()?;
            return Ok(());
        }
        let phase_pct = if self.total > 0 {
            ((done as f64 * 100.0) / self.total as f64).min(100.0)
        } else {
            100.0
        };
        let percent = phase_pct.floor() as u64;
        let now = Instant::now();
        if p.stream {
            if !(self.last.is_none() || done == self.total)
                && self.last.is_some_and(|(last, at)| {
                    last == percent && now.duration_since(at) < Duration::from_millis(250)
                })
            {
                return Ok(());
            }
            let snap = p.telemetry_snapshot();
            let found = p.found_count.load(Relaxed);
            crate::json(&serde_json::json!({
                "event": "progress",
                "phase": self.name,
                "done": done,
                "total": self.total,
                "bytes_read": snap.bytes_read,
                "total_bytes": snap.total_bytes,
                "current_offset": snap.current_offset,
                "current_block": snap.current_block,
                "total_blocks": snap.total_blocks,
                "block_size": snap.block_size,
                "rate_bps": snap.rate_bps,
                "elapsed_secs": snap.elapsed_secs,
                "eta_secs": snap.eta_secs,
                "found": found,
            }))?;
            self.last = Some((percent, now));
            return Ok(());
        }
        if p.agent {
            if self.last.is_some_and(|(last, at)| {
                last == percent && now.duration_since(at) < Duration::from_secs(3)
            }) {
                return Ok(());
            }
            crate::json(
                &serde_json::json!({"event":"progress","phase":self.name,"done":done,"total":self.total}),
            )?;
        } else {
            let interval = if p.terminal {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(3)
            };
            if !(p.terminal && (self.last.is_none() || done == self.total))
                && p.last_human
                    .get()
                    .is_some_and(|at| now.duration_since(at) < interval)
            {
                return Ok(());
            }
            let mut err = io::stderr().lock();
            if p.terminal {
                let snap = p.telemetry_snapshot();
                let line = format_cli_line(self.label, &snap, phase_pct, 80);
                write!(err, "\r{line}\x1b[K")?;
                p.line_open.set(done != self.total);
                if done == self.total {
                    writeln!(err)?;
                }
                err.flush()?;
            } else {
                writeln!(err, "{}  {}%  {}/{}", self.label, percent, done, self.total)?;
            }
            p.last_human.set(Some(now));
        }
        self.last = Some((percent, now));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_and_rate_formatting_cover_all_ranges() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(3 * 60 + 12), "3m12s");
        assert_eq!(format_duration(3600 + 24 * 60), "1h24m");
        assert_eq!(format_duration(2 * 86_400 + 3 * 3600), "2d03h");
        assert_eq!(format_duration(100 * 86_400), ">99d");
        assert_eq!(format_duration(500 * 86_400), ">99d");

        assert_eq!(format_eta(None), "--");
        assert_eq!(format_eta(Some(45)), "45s");

        assert_eq!(format_rate(512), "512 B/s");
        assert_eq!(format_rate(2048), "2.0 KiB/s");
        assert_eq!(format_rate(10 * 1024 * 1024), "10.0 MiB/s");
        assert_eq!(format_rate(2 * 1024 * 1024 * 1024), "2.0 GiB/s");

        assert_eq!(format_block_size(0), "512B");
        assert_eq!(format_block_size(512), "512B");
        assert_eq!(format_block_size(1024), "1K");
        assert_eq!(format_block_size(4096), "4K");
        assert_eq!(format_block_size(65_536), "64K");
        assert_eq!(format_block_size(1 << 20), "1M");
        assert_eq!(format_block_count(999), "999");
        assert_eq!(format_block_count(12_345), "12.3k");
        assert_eq!(format_block_count(98_304), "98.3k");
        assert_eq!(format_block_count(2_500_000), "2.5M");
        assert_eq!(format_block_grouped(12_345), "12,345");
        assert_eq!(format_block_grouped(98_304), "98,304");
    }

    #[test]
    fn block_position_and_cli_line_include_block_telemetry() {
        let t0 = Instant::now();
        let total = 98_304u64 * 4096;
        let offset = 12_345u64 * 4096;
        let mut tel = Telemetry::new_at(total, t0);
        tel.record_with_position_at(offset, total, offset, 4096, t0 + Duration::from_secs(1));
        let snap = tel.snapshot_at(t0 + Duration::from_secs(1));
        assert_eq!(snap.block_size, 4096);
        assert_eq!(snap.current_offset, offset);
        assert_eq!(snap.current_block, 12_345);
        assert_eq!(snap.total_blocks, 98_304);
        let wide = format_cli_line("Scanning", &snap, 12.5, 120);
        assert!(wide.contains("blk 12,345/98,304 (4K)"), "{wide}");
        let narrow = format_cli_line("Scanning", &snap, 12.5, 80);
        assert!(narrow.contains("12.3k/98.3k(4K)"), "{narrow}");
    }

    #[test]
    fn telemetry_windows_sparkline_eta_and_stall_detection() {
        let t0 = Instant::now();
        let total = 1000u64;
        let mut tel = Telemetry::new_at(total, t0);

        // Initial unsampled sparkline is all idle dots.
        let s0 = tel.snapshot_at(t0);
        assert_eq!(s0.sparkline(10), "··········");
        assert_eq!(s0.eta_secs, None);
        assert!(!s0.stalled);

        // Ramp up over 3 seconds (500ms buckets): 50, 100, 150, 200, 0, 0 B/step.
        let mut bytes = 0u64;
        for (step, delta) in [50u64, 100, 150, 200].into_iter().enumerate() {
            bytes += delta;
            let at = t0 + Duration::from_millis((step as u64 + 1) * 500);
            tel.record_at(bytes, total, at);
        }
        let s_ramp = tel.snapshot_at(t0 + Duration::from_secs(2));
        // Over 2s window, 500 bytes / 2s = 250 B/s.
        assert!(
            (240..=260).contains(&s_ramp.rate_bps),
            "{}",
            s_ramp.rate_bps
        );
        assert!(
            (240..=260).contains(&s_ramp.eta_rate_bps),
            "{}",
            s_ramp.eta_rate_bps
        );
        assert_eq!(s_ramp.eta_secs, Some(2));
        assert_eq!(s_ramp.elapsed_secs, 2);
        let spark = s_ramp.sparkline(10);
        assert_eq!(spark.chars().count(), 10);
        assert!(spark.starts_with("······"), "{spark}");
        assert!(spark.ends_with('█'), "{spark}");
        for ch in spark.chars() {
            assert!(ch == SPARK_IDLE || SPARK_CHARS.contains(&ch), "{spark}");
        }

        // Burst in the last 2s should raise 2s rate higher than 6s smoothed ETA rate.
        let t_burst = t0 + Duration::from_secs(4);
        tel.record_at(bytes + 200, total, t_burst);
        let s_burst = tel.snapshot_at(t_burst);
        // 2s window: +200 over 2s -> 100 B/s; 6s window: 700 over 4s -> 175 B/s.
        assert!(
            (95..=105).contains(&s_burst.rate_bps),
            "{}",
            s_burst.rate_bps
        );
        assert!(
            (170..=180).contains(&s_burst.eta_rate_bps),
            "{}",
            s_burst.eta_rate_bps
        );
        assert!(s_burst.eta_secs.is_some());

        // Zero progress for 3s triggers stall detection.
        let t_stall = t_burst + Duration::from_secs(3);
        tel.record_at(bytes + 200, total, t_stall);
        let s_stall = tel.snapshot_at(t_stall);
        assert!(s_stall.stalled);
        assert_eq!(s_stall.rate_bps, 0);
        assert!(s_stall.sparkline(6).ends_with(SPARK_IDLE));

        // Pause suppresses stall detection and freezes elapsed time.
        tel.set_paused_at(true, t_stall);
        let s_paused = tel.snapshot_at(t_stall + Duration::from_secs(10));
        assert!(s_paused.paused);
        assert!(!s_paused.stalled);
        assert_eq!(s_paused.elapsed_secs, s_stall.elapsed_secs);
        tel.set_paused_at(false, t_stall + Duration::from_secs(10));
        let s_resumed = tel.snapshot_at(t_stall + Duration::from_secs(11));
        assert!(!s_resumed.paused);
        assert!(!s_resumed.stalled);
        assert_eq!(s_resumed.elapsed_secs, s_stall.elapsed_secs + 1);
    }

    #[test]
    fn pause_gate_blocks_without_spinning_and_resumes_or_stops_instantly() {
        let monitor = Arc::new(Monitor::default());
        monitor.set_paused(true);
        let entered = Arc::new(AtomicBool::new(false));
        let woke = Arc::new(AtomicBool::new(false));
        let (m2, e2, w2) = (
            Arc::clone(&monitor),
            Arc::clone(&entered),
            Arc::clone(&woke),
        );
        let handle = std::thread::spawn(move || {
            e2.store(true, Release);
            m2.wait_if_paused();
            w2.store(true, Release);
        });
        while !entered.load(Acquire) {
            std::thread::yield_now();
        }
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !woke.load(Acquire),
            "worker must remain parked while paused"
        );
        monitor.set_paused(false);
        handle.join().unwrap();
        assert!(woke.load(Acquire), "worker must wake immediately on resume");

        // Stop also wakes a paused worker immediately.
        monitor.set_paused(true);
        let woke2 = Arc::new(AtomicBool::new(false));
        let (m3, w3) = (Arc::clone(&monitor), Arc::clone(&woke2));
        let handle2 = std::thread::spawn(move || {
            m3.wait_if_paused();
            w3.store(true, Release);
        });
        std::thread::sleep(Duration::from_millis(30));
        monitor.stop();
        handle2.join().unwrap();
        assert!(woke2.load(Acquire), "stop must wake a paused worker");
        assert!(monitor.stopped());

        // Exercise Progress::set_paused / wait_if_paused wrappers directly.
        let p = Progress::monitored(Arc::new(Monitor::default()));
        p.set_paused(true);
        p.set_paused(false);
        p.wait_if_paused();
    }
}
