//! GNU-ddrescue-compatible atomic mapfile tracking contiguous, non-overlapping byte ranges
//! covering `0..source_len`.
//!
//! Status codes:
//! - `?` (`NonTried`): Not yet attempted.
//! - `*` (`NonTrimmed`): Failed during coarse copy pass; awaiting leading-edge trim.
//! - `/` (`NonScraped`): Failed during trim or behind a bad leading sector; awaiting reverse scrape.
//! - `-` (`BadSector`): Unreadable after retry pass (zero-filled in output image).
//! - `+` (`Finished`): Successfully rescued.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path};

/// Magic identifier emitted in the mapfile header comment.
pub const MAPFILE_MAGIC: &str = "necrofs-rescue-map v1";
/// Maximum mapfile size accepted when loading from disk (64 MiB).
const MAX_MAPFILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of parsed range records accepted (prevents OOM on hostile mapfiles).
const MAX_MAPFILE_RANGES: usize = 2_000_000;

/// GNU-ddrescue-compatible block status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockStatus {
    NonTried,
    NonTrimmed,
    NonScraped,
    BadSector,
    Finished,
}

impl BlockStatus {
    /// Single-character status symbol used in mapfiles (`?`, `*`, `/`, `-`, `+`).
    pub fn as_char(self) -> char {
        match self {
            Self::NonTried => '?',
            Self::NonTrimmed => '*',
            Self::NonScraped => '/',
            Self::BadSector => '-',
            Self::Finished => '+',
        }
    }

    /// Parse a single-character mapfile status symbol.
    pub fn from_char(c: char) -> Option<Self> {
        match c {
            '?' => Some(Self::NonTried),
            '*' => Some(Self::NonTrimmed),
            '/' => Some(Self::NonScraped),
            '-' => Some(Self::BadSector),
            '+' => Some(Self::Finished),
            _ => None,
        }
    }
}

/// One contiguous byte interval and its current rescue state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRange {
    pub offset: u64,
    pub length: u64,
    pub status: BlockStatus,
}

impl MapRange {
    /// Exclusive end byte offset (saturating).
    pub fn end(self) -> u64 {
        self.offset.saturating_add(self.length)
    }
}

/// Aggregate byte and bad-area counters computed from a [`RescueMap`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapStats {
    pub rescued_bytes: u64,
    pub non_tried_bytes: u64,
    pub non_trimmed_bytes: u64,
    pub non_scraped_bytes: u64,
    pub bad_bytes: u64,
    pub remaining_bytes: u64,
    pub bad_areas: u64,
}

/// In-memory mapfile state maintaining the invariant that `ranges` is sorted, contiguous,
/// non-empty (when `source_len > 0`), coalesced, and covers exactly `0..source_len`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueMap {
    pub source_len: u64,
    pub sector_size: u32,
    pub current_phase: String,
    pub current_pos: u64,
    pub current_status: BlockStatus,
    pub current_pass: u32,
    pub passes_completed: u32,
    pub retry_round: u32,
    pub priority_ranges_rescued: u64,
    pub ranges: Vec<MapRange>,
}

impl RescueMap {
    /// Create a new mapfile covering `0..source_len` as `NonTried` (`?`).
    pub fn new(source_len: u64, sector_size: u32) -> Self {
        let sector_size = sector_size.max(512);
        let ranges = if source_len == 0 {
            Vec::new()
        } else {
            vec![MapRange {
                offset: 0,
                length: source_len,
                status: BlockStatus::NonTried,
            }]
        };
        Self {
            source_len,
            sector_size,
            current_phase: "priority".to_owned(),
            current_pos: 0,
            current_status: BlockStatus::NonTried,
            current_pass: 1,
            passes_completed: 0,
            retry_round: 0,
            priority_ranges_rescued: 0,
            ranges,
        }
    }

    /// Assign `status` to `[offset, offset + length)` (clipped to `0..source_len`),
    /// splitting affected ranges and coalescing adjacent equal-status neighbors.
    pub fn set_range(&mut self, offset: u64, length: u64, status: BlockStatus) {
        if length == 0 || offset >= self.source_len {
            return;
        }
        let end = offset.saturating_add(length).min(self.source_len);
        if end <= offset {
            return;
        }
        // Index of first range whose end > offset.
        let first = self.ranges.partition_point(|r| r.end() <= offset);
        if first >= self.ranges.len() {
            return;
        }
        // Index just past the last range whose offset < end.
        let last = self.ranges.partition_point(|r| r.offset < end);
        if first >= last {
            return;
        }
        // Fast path: single enclosing range already has the desired status.
        if last == first + 1 && self.ranges[first].status == status {
            return;
        }

        let mut replacement = Vec::with_capacity(4);
        // Expand window by one neighbor on each side when possible so coalescing stays local.
        let win_start = first.saturating_sub(1);
        let win_end = (last + 1).min(self.ranges.len());

        if win_start < first {
            push_coalesced(&mut replacement, self.ranges[win_start]);
        }
        let left_item = self.ranges[first];
        if left_item.offset < offset {
            push_coalesced(
                &mut replacement,
                MapRange {
                    offset: left_item.offset,
                    length: offset - left_item.offset,
                    status: left_item.status,
                },
            );
        }
        push_coalesced(
            &mut replacement,
            MapRange {
                offset,
                length: end - offset,
                status,
            },
        );
        let right_item = self.ranges[last - 1];
        if right_item.end() > end {
            push_coalesced(
                &mut replacement,
                MapRange {
                    offset: end,
                    length: right_item.end() - end,
                    status: right_item.status,
                },
            );
        }
        if last < win_end {
            push_coalesced(&mut replacement, self.ranges[last]);
        }

        self.ranges.splice(win_start..win_end, replacement);
    }

    /// Return all sub-intervals of `[offset, offset + length)` whose status satisfies `pred`.
    pub fn ranges_matching(
        &self,
        offset: u64,
        length: u64,
        mut pred: impl FnMut(BlockStatus) -> bool,
    ) -> Vec<(u64, u64)> {
        if length == 0 || offset >= self.source_len {
            return Vec::new();
        }
        let end = offset.saturating_add(length).min(self.source_len);
        let first = self.ranges.partition_point(|r| r.end() <= offset);
        let mut out = Vec::new();
        for r in self.ranges.get(first..).unwrap_or(&[]) {
            if r.offset >= end {
                break;
            }
            if pred(r.status) {
                let lo = r.offset.max(offset);
                let hi = r.end().min(end);
                if hi > lo {
                    out.push((lo, hi - lo));
                }
            }
        }
        out
    }

    /// Return the first range overlapping `[start, end)` whose status satisfies `pred`.
    pub fn first_matching(
        &self,
        start: u64,
        end: u64,
        mut pred: impl FnMut(BlockStatus) -> bool,
    ) -> Option<MapRange> {
        let clamped_end = end.min(self.source_len);
        if start >= clamped_end {
            return None;
        }
        let first = self.ranges.partition_point(|r| r.end() <= start);
        for r in self.ranges.get(first..).unwrap_or(&[]) {
            if r.offset >= clamped_end {
                break;
            }
            if pred(r.status) {
                let lo = r.offset.max(start);
                let hi = r.end().min(clamped_end);
                if hi > lo {
                    return Some(MapRange {
                        offset: lo,
                        length: hi - lo,
                        status: r.status,
                    });
                }
            }
        }
        None
    }

    /// Return the last range overlapping `[start, end)` whose status satisfies `pred`.
    pub fn last_matching(
        &self,
        start: u64,
        end: u64,
        mut pred: impl FnMut(BlockStatus) -> bool,
    ) -> Option<MapRange> {
        let clamped_end = end.min(self.source_len);
        if start >= clamped_end {
            return None;
        }
        let last = self.ranges.partition_point(|r| r.offset < clamped_end);
        for r in self.ranges.get(..last).unwrap_or(&[]).iter().rev() {
            if r.end() <= start {
                break;
            }
            if pred(r.status) {
                let lo = r.offset.max(start);
                let hi = r.end().min(clamped_end);
                if hi > lo {
                    return Some(MapRange {
                        offset: lo,
                        length: hi - lo,
                        status: r.status,
                    });
                }
            }
        }
        None
    }

    /// Check whether every byte in `[offset, offset + length)` is marked `Finished` (`+`).
    pub fn is_fully_finished(&self, offset: u64, length: u64) -> bool {
        if length == 0 {
            return true;
        }
        let Some(end) = offset.checked_add(length) else {
            return false;
        };
        if end > self.source_len {
            return false;
        }
        let first = self.ranges.partition_point(|r| r.end() <= offset);
        let Some(r) = self.ranges.get(first) else {
            return false;
        };
        r.status == BlockStatus::Finished && r.offset <= offset && r.end() >= end
    }

    /// Highest exclusive end offset covered by a `Finished` (`+`) range.
    pub fn max_finished_end(&self) -> u64 {
        self.ranges
            .iter()
            .rev()
            .find(|r| r.status == BlockStatus::Finished)
            .map_or(0, |r| r.end())
    }

    /// Compute aggregate byte totals and bad-area count across all ranges.
    pub fn stats(&self) -> MapStats {
        let mut s = MapStats::default();
        for r in &self.ranges {
            match r.status {
                BlockStatus::Finished => s.rescued_bytes = s.rescued_bytes.saturating_add(r.length),
                BlockStatus::NonTried => {
                    s.non_tried_bytes = s.non_tried_bytes.saturating_add(r.length);
                }
                BlockStatus::NonTrimmed => {
                    s.non_trimmed_bytes = s.non_trimmed_bytes.saturating_add(r.length);
                }
                BlockStatus::NonScraped => {
                    s.non_scraped_bytes = s.non_scraped_bytes.saturating_add(r.length);
                }
                BlockStatus::BadSector => {
                    s.bad_bytes = s.bad_bytes.saturating_add(r.length);
                    s.bad_areas = s.bad_areas.saturating_add(1);
                }
            }
        }
        s.remaining_bytes = s
            .non_tried_bytes
            .saturating_add(s.non_trimmed_bytes)
            .saturating_add(s.non_scraped_bytes);
        s
    }

    /// Serialize this mapfile in deterministic GNU-ddrescue-compatible text format.
    pub fn to_map_string(&self) -> String {
        let stats = self.stats();
        let mut out = String::with_capacity(256 + self.ranges.len().saturating_mul(28));
        out.push_str("# ");
        out.push_str(MAPFILE_MAGIC);
        out.push('\n');
        out.push_str(&format!("# source_size: {}\n", self.source_len));
        out.push_str(&format!("# sector_size: {}\n", self.sector_size));
        out.push_str(&format!("# phase: {}\n", self.current_phase));
        out.push_str(&format!("# passes_completed: {}\n", self.passes_completed));
        out.push_str(&format!("# retry_round: {}\n", self.retry_round));
        out.push_str(&format!(
            "# priority_ranges_rescued: {}\n",
            self.priority_ranges_rescued
        ));
        out.push_str(&format!("# rescued_bytes: {}\n", stats.rescued_bytes));
        out.push_str(&format!("# bad_bytes: {}\n", stats.bad_bytes));
        out.push_str(&format!("# remaining_bytes: {}\n", stats.remaining_bytes));
        out.push_str("# current_pos  current_status  current_pass\n");
        out.push_str(&format!(
            "0x{:08X}     {}               {}\n",
            self.current_pos,
            self.current_status.as_char(),
            self.current_pass
        ));
        out.push_str("#      pos        size  status\n");
        for r in &self.ranges {
            out.push_str(&format!(
                "0x{:08X}  0x{:08X}  {}\n",
                r.offset,
                r.length,
                r.status.as_char()
            ));
        }
        out
    }

    /// Parse a mapfile and strictly validate that it matches `expected_source_len` with
    /// contiguous, non-overlapping coverage over `0..expected_source_len`.
    pub fn parse(text: &str, expected_source_len: u64) -> Result<Self> {
        let mut header_source_size: Option<u64> = None;
        let mut sector_size = 512u32;
        let mut current_phase = "copy".to_owned();
        let mut passes_completed = 0u32;
        let mut retry_round = 0u32;
        let mut priority_ranges_rescued = 0u64;

        let mut status_seen = false;
        let mut current_pos = 0u64;
        let mut current_status = BlockStatus::NonTried;
        let mut current_pass = 1u32;
        let mut ranges: Vec<MapRange> = Vec::new();

        for (line_idx, raw_line) in text.lines().enumerate() {
            let line_no = line_idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(comment) = trimmed.strip_prefix('#') {
                let c = comment.trim();
                if let Some(val) = c.strip_prefix("source_size:") {
                    header_source_size = Some(parse_u64(val.trim()).ok_or_else(|| {
                        Error::Invalid(format!(
                            "rescue mapfile line {line_no}: invalid source_size"
                        ))
                    })?);
                } else if let Some(val) = c.strip_prefix("sector_size:") {
                    let s = parse_u64(val.trim()).ok_or_else(|| {
                        Error::Invalid(format!(
                            "rescue mapfile line {line_no}: invalid sector_size"
                        ))
                    })?;
                    sector_size = u32::try_from(s).ok().filter(|&v| v >= 512).ok_or_else(|| {
                        Error::Invalid(format!(
                            "rescue mapfile line {line_no}: sector_size out of range"
                        ))
                    })?;
                } else if let Some(val) = c.strip_prefix("phase:") {
                    let p = val.trim();
                    if !p.is_empty() {
                        current_phase = p.to_owned();
                    }
                } else if let Some(val) = c.strip_prefix("passes_completed:") {
                    passes_completed = val.trim().parse::<u32>().map_err(|_| {
                        Error::Invalid(format!(
                            "rescue mapfile line {line_no}: invalid passes_completed"
                        ))
                    })?;
                } else if let Some(val) = c.strip_prefix("retry_round:") {
                    retry_round = val.trim().parse::<u32>().map_err(|_| {
                        Error::Invalid(format!(
                            "rescue mapfile line {line_no}: invalid retry_round"
                        ))
                    })?;
                } else if let Some(val) = c.strip_prefix("priority_ranges_rescued:") {
                    priority_ranges_rescued = val.trim().parse::<u64>().map_err(|_| {
                        Error::Invalid(format!(
                            "rescue mapfile line {line_no}: invalid priority_ranges_rescued"
                        ))
                    })?;
                }
                continue;
            }

            let fields: Vec<&str> = trimmed.split_whitespace().collect();
            if !status_seen {
                if fields.len() < 2 || fields.len() > 3 {
                    return Err(Error::Invalid(format!(
                        "rescue mapfile line {line_no}: expected current_pos, status, [pass]"
                    )));
                }
                current_pos = parse_u64(fields[0]).ok_or_else(|| {
                    Error::Invalid(format!(
                        "rescue mapfile line {line_no}: invalid current_pos"
                    ))
                })?;
                current_status = parse_status(fields[1]).ok_or_else(|| {
                    Error::Invalid(format!(
                        "rescue mapfile line {line_no}: invalid status code '{}'",
                        fields[1]
                    ))
                })?;
                if let Some(pass_str) = fields.get(2) {
                    current_pass = pass_str.parse::<u32>().map_err(|_| {
                        Error::Invalid(format!(
                            "rescue mapfile line {line_no}: invalid current_pass"
                        ))
                    })?;
                }
                status_seen = true;
                continue;
            }

            if fields.len() != 3 {
                return Err(Error::Invalid(format!(
                    "rescue mapfile line {line_no}: expected '<pos> <size> <status>'"
                )));
            }
            if ranges.len() >= MAX_MAPFILE_RANGES {
                return Err(Error::Invalid(
                    "rescue mapfile exceeds maximum supported range count".into(),
                ));
            }
            let offset = parse_u64(fields[0]).ok_or_else(|| {
                Error::Invalid(format!("rescue mapfile line {line_no}: invalid pos"))
            })?;
            let length = parse_u64(fields[1]).ok_or_else(|| {
                Error::Invalid(format!("rescue mapfile line {line_no}: invalid size"))
            })?;
            let status = parse_status(fields[2]).ok_or_else(|| {
                Error::Invalid(format!(
                    "rescue mapfile line {line_no}: invalid status code '{}'",
                    fields[2]
                ))
            })?;
            if length == 0 {
                return Err(Error::Invalid(format!(
                    "rescue mapfile line {line_no}: zero-length range"
                )));
            }
            let end = offset.checked_add(length).ok_or_else(|| {
                Error::Invalid(format!("rescue mapfile line {line_no}: range overflow"))
            })?;
            let expected_off = ranges.last().map_or(0, |r| r.end());
            if offset != expected_off {
                return Err(Error::Invalid(format!(
                    "rescue mapfile line {line_no}: non-contiguous or overlapping range (expected offset {expected_off}, got {offset})"
                )));
            }
            if end > expected_source_len {
                return Err(Error::Invalid(format!(
                    "rescue mapfile source size mismatch: range end {end} exceeds source size {expected_source_len}"
                )));
            }
            push_coalesced(
                &mut ranges,
                MapRange {
                    offset,
                    length,
                    status,
                },
            );
        }

        if let Some(declared) = header_source_size
            && declared != expected_source_len
        {
            return Err(Error::Invalid(format!(
                "rescue mapfile source size mismatch: mapfile declares {declared} bytes, source is {expected_source_len} bytes"
            )));
        }
        if !status_seen {
            return Err(Error::Invalid(
                "rescue mapfile missing current_pos status line".into(),
            ));
        }
        let covered = ranges.last().map_or(0, |r| r.end());
        if covered != expected_source_len {
            return Err(Error::Invalid(format!(
                "rescue mapfile source size mismatch: ranges cover {covered} bytes, source is {expected_source_len} bytes"
            )));
        }
        if current_pos > expected_source_len {
            current_pos = expected_source_len;
        }
        Ok(Self {
            source_len: expected_source_len,
            sector_size,
            current_phase,
            current_pos,
            current_status,
            current_pass,
            passes_completed,
            retry_round,
            priority_ranges_rescued,
            ranges,
        })
    }

    /// Atomically write the serialized mapfile (write temp file in same directory, fsync, rename).
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        let text = self.to_map_string();
        tmp.write_all(text.as_bytes())?;
        tmp.flush()?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| Error::Io(e.error))?;
        Ok(())
    }

    /// Load and validate a mapfile from disk against `expected_source_len`.
    pub fn load(path: &Path, expected_source_len: u64) -> Result<Self> {
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_MAPFILE_BYTES {
            return Err(Error::Invalid(format!(
                "rescue mapfile {} exceeds {MAX_MAPFILE_BYTES}-byte limit",
                path.display()
            )));
        }
        let text = fs::read_to_string(path)?;
        Self::parse(&text, expected_source_len)
    }
}

fn push_coalesced(out: &mut Vec<MapRange>, range: MapRange) {
    if range.length == 0 {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.status == range.status
        && last.end() == range.offset
    {
        last.length = last.length.saturating_add(range.length);
        return;
    }
    out.push(range);
}

fn parse_u64(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn parse_status(s: &str) -> Option<BlockStatus> {
    let mut chars = s.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    BlockStatus::from_char(ch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_splits_and_roundtrips_mapfile() {
        let mut m = RescueMap::new(4096, 512);
        assert_eq!(m.ranges.len(), 1);
        m.set_range(1024, 512, BlockStatus::NonTrimmed);
        m.set_range(1536, 512, BlockStatus::NonTrimmed);
        assert_eq!(m.ranges.len(), 3);
        assert_eq!(m.ranges[1].status, BlockStatus::NonTrimmed);
        assert_eq!(m.ranges[1].length, 1024);

        m.set_range(1024, 512, BlockStatus::Finished);
        m.set_range(0, 1024, BlockStatus::Finished);
        assert_eq!(m.ranges.len(), 3);
        assert_eq!(
            m.ranges[0],
            MapRange {
                offset: 0,
                length: 1536,
                status: BlockStatus::Finished
            }
        );

        m.set_range(1536, 512, BlockStatus::NonScraped);
        m.set_range(1536, 512, BlockStatus::BadSector);
        m.current_phase = "retry".to_owned();
        m.current_pos = 1536;
        m.current_status = BlockStatus::BadSector;
        m.passes_completed = 3;

        let text = m.to_map_string();
        assert!(text.contains(MAPFILE_MAGIC));
        assert!(text.contains("source_size: 4096"));
        let parsed = RescueMap::parse(&text, 4096).unwrap();
        assert_eq!(parsed, m);
        let st = parsed.stats();
        assert_eq!(st.rescued_bytes, 1536);
        assert_eq!(st.bad_bytes, 512);
        assert_eq!(st.non_tried_bytes, 2048);
        assert_eq!(st.bad_areas, 1);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rescue.map");
        m.save_atomic(&path).unwrap();
        assert_eq!(RescueMap::load(&path, 4096).unwrap(), m);
    }

    #[test]
    fn rejects_size_mismatch_gaps_and_bad_status() {
        let mut m = RescueMap::new(4096, 512);
        m.set_range(0, 2048, BlockStatus::Finished);
        let text = m.to_map_string();
        assert!(RescueMap::parse(&text, 8192).is_err());
        assert!(RescueMap::parse(&text, 2048).is_err());

        let gap = "# necrofs-rescue-map v1\n0x0 + 1\n0x0 0x200 +\n0x400 0x200 ?\n";
        assert!(RescueMap::parse(gap, 1536).is_err());

        let bad_sym = "# necrofs-rescue-map v1\n0x0 + 1\n0x0 0x200 X\n";
        assert!(RescueMap::parse(bad_sym, 512).is_err());
    }

    #[test]
    fn handles_zero_length_source() {
        let m = RescueMap::new(0, 512);
        let text = m.to_map_string();
        let parsed = RescueMap::parse(&text, 0).unwrap();
        assert_eq!(parsed.source_len, 0);
        assert!(parsed.ranges.is_empty());
        assert_eq!(parsed.stats().remaining_bytes, 0);
    }
}
