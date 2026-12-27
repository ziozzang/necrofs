//! Copy-on-Write shadow repair overlay engine (`NFOVL001`).
//!
//! Enables applying offline repairs (`check --repair`, `part` write subcommands, `fs put|mkdir|rm`)
//! into a disposable, checksummed overlay file while keeping `--source` strictly `O_RDONLY`,
//! previewing the repaired disk through every read command (`--overlay <PATH>`), inspecting exact
//! modified byte/sector ranges (`necrofs overlay inspect`), committing verified patches safely with
//! a reversible `.nfovlbak` rollback backup (`necrofs overlay apply`), and reverting cleanly
//! (`necrofs overlay rollback`).
//!
//! File format (`NFOVL001`):
//! - Bytes `0..8`: magic `b"NFOVL001"`
//! - Bytes `8..12`: little-endian `u32` JSON header length (capped at 16 MiB)
//! - Bytes `12..12 + header_len`: UTF-8 JSON [`OverlayHeader`]
//! - Remaining bytes: raw concatenated patch payloads for `header.ranges` in ascending offset order
//!
//! Safety guarantees:
//! - `--source` is never modified when creating, reading through, or inspecting an overlay.
//! - `overlay apply` and `overlay rollback` default to `--dry-run` (0 bytes written to `--source`).
//! - Committing writes requires BOTH `--allow-write` AND `--i-understand-this-erases <EXACT_SOURCE>`,
//!   refuses `--agent` (`HUMAN_REQUIRED`, exit 22), refuses mounted sources (`LIVE_SOURCE`, exit 22),
//!   refuses system disks (`SYSTEM_DISK`, exit 22), refuses read-only containers
//!   (`READONLY_CONTAINER`, exit 20), and refuses mismatched source size/identity
//!   (`OVERLAY_SOURCE_MISMATCH`, exit 20).
//! - Disk writes are sequential with `sync_all()`; the OS kernel is never notified.

#[cfg(feature = "cli")]
use crate::agent::Output;
use crate::disk::Selection;
use crate::error::{Error, Result};
use crate::safety::access::Access;
use crate::safety::guard::Source;
use crate::safety::reader::BlockReader;
use chrono::Utc;
#[cfg(feature = "cli")]
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Mutex;
use tempfile::NamedTempFile;

pub(crate) const MAGIC: &[u8; 8] = b"NFOVL001";
pub(crate) const FORMAT_VERSION: u32 = 1;
const MAX_HEADER_BYTES: usize = 16 << 20;
const FP_HEAD_BYTES: u64 = 1 << 20;
const FP_MID_BYTES: u64 = 64 << 10;
const FP_TAIL_BYTES: u64 = 64 << 10;
const STREAM_CHUNK: usize = 1 << 20;

const DISK_ONLY_NOTICE: &str = "Overlay applied to disk only. The OS kernel was not notified; re-plug the disk or reload partitions if you want the OS to see the change.";

/// One contiguous, packed byte patch inside an `NFOVL001` overlay file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayRangeMeta {
    pub offset: u64,
    pub length: u64,
    pub payload_offset: u64,
}

/// Self-describing header serialized in UTF-8 JSON after the `NFOVL001` magic and length prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayHeader {
    pub format_version: u32,
    pub created_at: String,
    pub operation: String,
    pub source_name: String,
    pub source_size: u64,
    pub virtual_size: u64,
    pub sector_size: u32,
    pub source_fingerprint_sha256: String,
    pub ranges: Vec<OverlayRangeMeta>,
    pub total_changed_bytes: u64,
    pub payload_sha256: String,
}

/// Human- and JSON-friendly summary of one modified byte/sector interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OverlayRangeReport {
    pub offset: u64,
    pub length: u64,
    pub end: u64,
    pub start_sector: u64,
    pub sector_count: u64,
}

/// Report returned by [`inspect_overlay`] and `necrofs overlay inspect`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OverlayInspectReport {
    pub overlay_path: String,
    pub format_version: u32,
    pub created_at: String,
    pub operation: String,
    pub source_name: String,
    pub source_size: u64,
    pub virtual_size: u64,
    pub sector_size: u32,
    pub source_fingerprint_sha256: String,
    pub source_matches: bool,
    pub range_count: usize,
    pub total_changed_bytes: u64,
    pub payload_sha256: String,
    pub overlay_sha256: String,
    pub ranges: Vec<OverlayRangeReport>,
    pub warnings: Vec<String>,
}

/// Options controlling [`apply_overlay`] and [`rollback_overlay`].
#[derive(Clone, Debug, Default)]
pub struct OverlayApplyOptions {
    pub dry_run: bool,
    pub allow_write: bool,
    pub confirm_source: Option<PathBuf>,
    pub backup: Option<PathBuf>,
    pub no_backup: bool,
    pub agent: bool,
}

/// Report returned by [`apply_overlay`], [`rollback_overlay`], `necrofs overlay apply`,
/// and `necrofs overlay rollback`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OverlayApplyReport {
    pub mode: String,
    pub applied: bool,
    pub dry_run: bool,
    pub overlay_path: String,
    pub source_path: String,
    pub format_version: u32,
    pub range_count: usize,
    pub total_changed_bytes: u64,
    pub bytes_written: u64,
    pub bytes_written_to_source: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub overlay_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_source_fingerprint_sha256: Option<String>,
    pub ranges: Vec<OverlayRangeReport>,
    pub kernel_notified: bool,
    pub notice: String,
    pub warnings: Vec<String>,
}

/// Summary returned after writing a new shadow overlay file.
#[derive(Clone, Debug)]
pub(crate) struct OverlayWriteStats {
    pub path: String,
    pub file_bytes: u64,
    pub total_changed_bytes: u64,
    pub range_count: usize,
    pub overlay_sha256: String,
}

// ---------------------------------------------------------------------------
// Fingerprinting & range helpers
// ---------------------------------------------------------------------------

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn read_span_into_hasher(
    hasher: &mut Sha256,
    mut start: u64,
    len: u64,
    read_at: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<()> {
    let mut left = len;
    let mut buf = vec![0u8; left.min(STREAM_CHUNK as u64) as usize];
    while left > 0 {
        let take = left.min(buf.len() as u64) as usize;
        read_at(start, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        start = start
            .checked_add(take as u64)
            .ok_or_else(|| Error::Invalid("fingerprint offset overflow".into()))?;
        left -= take as u64;
    }
    Ok(())
}

/// Compute a fast, deterministic base-source fingerprint from size, sector size, and bounded
/// head/middle/tail samples so identity mismatches and double-applies are caught without reading
/// multi-terabyte sources end to end.
pub(crate) fn compute_fingerprint(
    size: u64,
    sector_size: u32,
    read_at: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(b"NFOVL-FP1");
    hasher.update(size.to_le_bytes());
    hasher.update(sector_size.to_le_bytes());
    if size > 0 {
        let head_len = size.min(FP_HEAD_BYTES);
        read_span_into_hasher(&mut hasher, 0, head_len, read_at)?;
        if size > FP_HEAD_BYTES {
            let mid_start = size / 2;
            let mid_len = (size - mid_start).min(FP_MID_BYTES);
            read_span_into_hasher(&mut hasher, mid_start, mid_len, read_at)?;
            let tail_len = size.min(FP_TAIL_BYTES);
            let tail_start = size - tail_len;
            read_span_into_hasher(&mut hasher, tail_start, tail_len, read_at)?;
        }
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn source_basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn format_ranges(ranges: &[OverlayRangeMeta], sector_size: u32) -> Vec<OverlayRangeReport> {
    let sec = u64::from(sector_size.max(512));
    ranges
        .iter()
        .map(|r| {
            let end = r.offset.saturating_add(r.length);
            let start_sector = r.offset / sec;
            let end_sector = end.div_ceil(sec);
            OverlayRangeReport {
                offset: r.offset,
                length: r.length,
                end,
                start_sector,
                sector_count: end_sector.saturating_sub(start_sector),
            }
        })
        .collect()
}

fn source_mismatch(msg: impl Into<String>) -> Error {
    Error::Output(format!("OVERLAY_SOURCE_MISMATCH: {}", msg.into()))
}

/// Validate that a requested `--shadow-overlay` output path does not lie on `--source`,
/// does not already exist, and has an existing parent directory.
pub(crate) fn guard_overlay_output(src: &Source, out_path: &Path) -> Result<PathBuf> {
    let abs_out = std::path::absolute(out_path)?;
    src.assert_not_on_source(&abs_out)?;
    let parent = abs_out
        .parent()
        .ok_or_else(|| Error::Output("missing parent directory for --shadow-overlay".into()))?;
    if !parent.is_dir() {
        return Err(Error::Output(
            "parent directory for --shadow-overlay must already exist".into(),
        ));
    }
    src.guard_staging_parent(parent)?;
    if let Ok(meta) = fs::symlink_metadata(&abs_out) {
        if meta.file_type().is_symlink() {
            return Err(Error::Output(format!(
                "--shadow-overlay target is a symlink and will not be overwritten: {}",
                abs_out.display()
            )));
        }
        return Err(Error::Output(format!(
            "--shadow-overlay target already exists and will not be overwritten: {}",
            abs_out.display()
        )));
    }
    Ok(abs_out)
}

fn canonical_or_abs(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn open_readonly_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|e| {
        Error::Invalid(format!(
            "cannot open {} read-only for overlay: {e}",
            path.display()
        ))
    })
}

fn open_rw_target(path: &Path, is_block: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if is_block {
            flags |= libc::O_EXCL | libc::O_NONBLOCK;
        }
        opts.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = is_block;
    opts.open(path).map_err(|e| {
        Error::Output(format!(
            "cannot open {} for applying overlay: {e}",
            path.display()
        ))
    })
}

fn create_new_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Error::Output(format!(
                "overlay backup file {} already exists and will not be overwritten",
                path.display()
            ))
        } else {
            Error::Io(e)
        }
    })
}

#[cfg(unix)]
fn is_block_device(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_block_device()
}

#[cfg(not(unix))]
fn is_block_device(_meta: &fs::Metadata) -> bool {
    false
}

fn default_backup_path(target: &Path, is_block: bool) -> PathBuf {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let base_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "disk".into());
    let (dir, stem) = if is_block {
        (
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            format!("necrofs-overlay-backup-{base_name}-{ts}"),
        )
    } else {
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        (
            parent.to_path_buf(),
            format!("{base_name}.overlay-backup-{ts}"),
        )
    };
    let candidate = dir.join(format!("{stem}.nfovlbak"));
    if !candidate.exists() {
        return candidate;
    }
    for n in 1u32..10_000 {
        let numbered = dir.join(format!("{stem}-{n}.nfovlbak"));
        if !numbered.exists() {
            return numbered;
        }
    }
    candidate
}

// ---------------------------------------------------------------------------
// OverlayReader (strictly read-only, thread-safe random access)
// ---------------------------------------------------------------------------

/// Verified read-only handle over an `NFOVL001` overlay file.
pub(crate) struct OverlayReader {
    path: PathBuf,
    header: OverlayHeader,
    payload_start: u64,
    overlay_sha256: String,
    file: Mutex<File>,
}

impl OverlayReader {
    /// Open, parse, and integrity-verify an `NFOVL001` overlay file.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(Error::Invalid(format!(
                "overlay {} is not a regular file",
                path.display()
            )));
        }
        let file_len = meta.len();
        if file_len < 12 {
            return Err(Error::Invalid(format!(
                "overlay {} is truncated (expected at least 12 bytes, found {file_len})",
                path.display()
            )));
        }
        let mut file = open_readonly_file(path)?;
        let mut prefix = [0u8; 12];
        file.read_exact(&mut prefix)?;
        if &prefix[..8] != MAGIC {
            return Err(Error::Invalid(format!(
                "overlay {} has an invalid magic header (expected NFOVL001)",
                path.display()
            )));
        }
        let header_len =
            u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]) as usize;
        if header_len == 0 || header_len > MAX_HEADER_BYTES {
            return Err(Error::Invalid("overlay header length out of bounds".into()));
        }
        let payload_start = 12u64
            .checked_add(header_len as u64)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| Error::Invalid("overlay file is truncated inside header".into()))?;
        let mut header_bytes = vec![0u8; header_len];
        file.read_exact(&mut header_bytes)?;
        let header: OverlayHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| Error::Invalid(format!("corrupt overlay header JSON: {e}")))?;

        if header.format_version != FORMAT_VERSION {
            return Err(Error::Invalid(format!(
                "unsupported overlay format version {} (expected {FORMAT_VERSION})",
                header.format_version
            )));
        }
        if !matches!(header.sector_size, 512 | 4096) {
            return Err(Error::Invalid(format!(
                "invalid overlay sector size {}",
                header.sector_size
            )));
        }
        if header.virtual_size < header.source_size {
            return Err(Error::Invalid(format!(
                "overlay virtual_size ({}) is smaller than source_size ({})",
                header.virtual_size, header.source_size
            )));
        }

        let mut prev_end = 0u64;
        let mut expected_payload = 0u64;
        for r in &header.ranges {
            let end = r
                .offset
                .checked_add(r.length)
                .ok_or_else(|| Error::Invalid("overlay range overflow".into()))?;
            if r.length == 0 || end > header.virtual_size || r.offset < prev_end {
                return Err(Error::Invalid(
                    "overlay ranges are empty, unsorted, overlapping, or out of bounds".into(),
                ));
            }
            if r.payload_offset != expected_payload {
                return Err(Error::Invalid(
                    "overlay range payload_offset does not match packed layout".into(),
                ));
            }
            prev_end = end;
            expected_payload = expected_payload
                .checked_add(r.length)
                .ok_or_else(|| Error::Invalid("overlay payload size overflow".into()))?;
        }
        if header.total_changed_bytes != expected_payload {
            return Err(Error::Invalid(format!(
                "overlay total_changed_bytes ({}) does not match range sum ({expected_payload})",
                header.total_changed_bytes
            )));
        }
        let actual_payload = file_len - payload_start;
        if actual_payload != expected_payload {
            return Err(Error::Invalid(format!(
                "overlay payload length mismatch: expected {expected_payload} bytes, found {actual_payload} bytes"
            )));
        }

        let mut payload_hasher = Sha256::new();
        let mut file_hasher = Sha256::new();
        file_hasher.update(prefix);
        file_hasher.update(&header_bytes);
        let mut buf = vec![0u8; STREAM_CHUNK];
        let mut left = actual_payload;
        while left > 0 {
            let take = left.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..take])?;
            payload_hasher.update(&buf[..take]);
            file_hasher.update(&buf[..take]);
            left -= take as u64;
        }
        let actual_payload_sha = hex_lower(&payload_hasher.finalize());
        if actual_payload_sha != header.payload_sha256 {
            return Err(Error::Invalid(format!(
                "overlay payload checksum mismatch: header says {}, computed {actual_payload_sha}",
                header.payload_sha256
            )));
        }
        let overlay_sha256 = hex_lower(&file_hasher.finalize());

        Ok(Self {
            path: path.to_path_buf(),
            header,
            payload_start,
            overlay_sha256,
            file: Mutex::new(file),
        })
    }

    pub(crate) fn header(&self) -> &OverlayHeader {
        &self.header
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.header.virtual_size
    }

    pub(crate) fn overlay_sha256(&self) -> &str {
        &self.overlay_sha256
    }

    /// Reject any source whose raw length or identity fingerprint differs from the overlay base.
    pub(crate) fn verify_source(&self, base_reader: &BlockReader) -> Result<()> {
        let actual_size = base_reader.source_length();
        if actual_size != self.header.source_size {
            return Err(source_mismatch(format!(
                "source size {actual_size} bytes does not match overlay base size {} bytes",
                self.header.source_size
            )));
        }
        let actual_fp =
            compute_fingerprint(actual_size, self.header.sector_size, &mut |at, buf| {
                base_reader.read_shared_raw(at, buf)
            })?;
        if actual_fp != self.header.source_fingerprint_sha256 {
            return Err(source_mismatch(format!(
                "source identity fingerprint {actual_fp} does not match overlay base fingerprint {}",
                self.header.source_fingerprint_sha256
            )));
        }
        Ok(())
    }

    fn read_payload_exact(&self, payload_offset: u64, out: &mut [u8]) -> Result<()> {
        let file_off = self
            .payload_start
            .checked_add(payload_offset)
            .ok_or_else(|| Error::Invalid("overlay payload offset overflow".into()))?;
        let mut guard = self
            .file
            .lock()
            .map_err(|_| Error::Invalid("overlay file lock poisoned".into()))?;
        guard.seek(SeekFrom::Start(file_off))?;
        guard.read_exact(out)?;
        Ok(())
    }

    /// Fill `out` starting at whole-source byte `abs_start`, serving covered intervals from the
    /// overlay payload and uncovered intervals from `read_base` (zero-filling past `base_size`).
    pub(crate) fn read_overlay_at(
        &self,
        abs_start: u64,
        base_size: u64,
        out: &mut [u8],
        mut read_base: impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let abs_end = abs_start
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("overlay read offset overflow".into()))?;
        let first_idx = self
            .header
            .ranges
            .partition_point(|r| r.offset.saturating_add(r.length) <= abs_start);
        if first_idx >= self.header.ranges.len() || self.header.ranges[first_idx].offset >= abs_end
        {
            return read_uncovered(abs_start, base_size, out, &mut read_base);
        }

        let mut cursor = abs_start;
        for r in &self.header.ranges[first_idx..] {
            if r.offset >= abs_end {
                break;
            }
            let r_end = r.offset.saturating_add(r.length);
            if r.offset > cursor {
                let gap_len = (r.offset - cursor) as usize;
                let dst_start = (cursor - abs_start) as usize;
                read_uncovered(
                    cursor,
                    base_size,
                    &mut out[dst_start..dst_start + gap_len],
                    &mut read_base,
                )?;
                cursor = r.offset;
            }
            let ov_end = r_end.min(abs_end);
            let ov_len = (ov_end - cursor) as usize;
            let dst_start = (cursor - abs_start) as usize;
            let payload_off = r
                .payload_offset
                .checked_add(cursor - r.offset)
                .ok_or_else(|| Error::Invalid("overlay payload offset overflow".into()))?;
            self.read_payload_exact(payload_off, &mut out[dst_start..dst_start + ov_len])?;
            cursor = ov_end;
        }
        if cursor < abs_end {
            let dst_start = (cursor - abs_start) as usize;
            read_uncovered(cursor, base_size, &mut out[dst_start..], &mut read_base)?;
        }
        Ok(())
    }

    fn compute_post_fingerprint(&self, base_reader: &BlockReader) -> Result<String> {
        let base_size = base_reader.source_length();
        compute_fingerprint(
            self.header.virtual_size,
            self.header.sector_size,
            &mut |at, buf| {
                self.read_overlay_at(at, base_size, buf, |b_at, b_buf| {
                    base_reader.read_shared_raw(b_at, b_buf)
                })
            },
        )
    }

    fn write_rollback_backup(
        &self,
        source_path: &Path,
        base_reader: &BlockReader,
        backup_path: &Path,
        post_fingerprint: &str,
    ) -> Result<()> {
        let base_size = base_reader.source_length();
        let mut ranges = Vec::with_capacity(self.header.ranges.len());
        let mut payload_cursor = 0u64;
        for r in &self.header.ranges {
            if r.offset >= base_size {
                continue;
            }
            let len = r.length.min(base_size - r.offset);
            if len == 0 {
                continue;
            }
            ranges.push(OverlayRangeMeta {
                offset: r.offset,
                length: len,
                payload_offset: payload_cursor,
            });
            payload_cursor = payload_cursor
                .checked_add(len)
                .ok_or_else(|| Error::Invalid("rollback backup payload overflow".into()))?;
        }

        let mut payload_hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_CHUNK];
        for r in &ranges {
            let mut left = r.length;
            let mut at = r.offset;
            while left > 0 {
                let take = left.min(buf.len() as u64) as usize;
                base_reader.read_shared_raw(at, &mut buf[..take])?;
                payload_hasher.update(&buf[..take]);
                at = at
                    .checked_add(take as u64)
                    .ok_or_else(|| Error::Invalid("rollback backup read overflow".into()))?;
                left -= take as u64;
            }
        }

        let header = OverlayHeader {
            format_version: FORMAT_VERSION,
            created_at: Utc::now().to_rfc3339(),
            operation: "rollback_backup".into(),
            source_name: source_basename(source_path),
            source_size: base_size,
            virtual_size: base_size,
            sector_size: self.header.sector_size,
            source_fingerprint_sha256: post_fingerprint.to_owned(),
            ranges,
            total_changed_bytes: payload_cursor,
            payload_sha256: hex_lower(&payload_hasher.finalize()),
        };
        let header_json = serde_json::to_vec(&header)?;
        if header_json.len() > MAX_HEADER_BYTES {
            return Err(Error::Invalid(
                "rollback backup header exceeds size cap".into(),
            ));
        }
        let mut file = create_new_nofollow(backup_path)?;
        file.write_all(MAGIC)?;
        file.write_all(&(header_json.len() as u32).to_le_bytes())?;
        file.write_all(&header_json)?;
        for r in &header.ranges {
            let mut left = r.length;
            let mut at = r.offset;
            while left > 0 {
                let take = left.min(buf.len() as u64) as usize;
                base_reader.read_shared_raw(at, &mut buf[..take])?;
                file.write_all(&buf[..take])?;
                at = at
                    .checked_add(take as u64)
                    .ok_or_else(|| Error::Invalid("rollback backup write overflow".into()))?;
                left -= take as u64;
            }
        }
        file.sync_all()?;
        Ok(())
    }
}

fn read_uncovered(
    abs_start: u64,
    base_size: u64,
    out: &mut [u8],
    read_base: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<()> {
    if abs_start >= base_size {
        out.fill(0);
        return Ok(());
    }
    let abs_end = abs_start
        .checked_add(out.len() as u64)
        .ok_or_else(|| Error::Invalid("overlay base read overflow".into()))?;
    if abs_end <= base_size {
        return read_base(abs_start, out);
    }
    let base_take = (base_size - abs_start) as usize;
    read_base(abs_start, &mut out[..base_take])?;
    out[base_take..].fill(0);
    Ok(())
}

// ---------------------------------------------------------------------------
// OverlayWriter (strictly read-only backing source, coalesced CoW segments)
// ---------------------------------------------------------------------------

/// Copy-on-Write recorder that reads from an `O_RDONLY` base source plus buffered writes and
/// persists the coalesced result as an `NFOVL001` overlay file without touching `--source`.
pub(crate) struct OverlayWriter {
    source_key: PathBuf,
    source_path: PathBuf,
    base_file: RefCell<File>,
    source_size: u64,
    virtual_size: u64,
    sector_size: u32,
    source_fingerprint_sha256: String,
    operation: String,
    segments: BTreeMap<u64, Vec<u8>>,
}

impl OverlayWriter {
    /// Create a new shadow overlay recorder bound to `source_path`, opening it strictly `O_RDONLY`.
    pub(crate) fn open_source(source_path: &Path, operation: &str) -> Result<Self> {
        let src = Source::resolve(source_path)?;
        let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
        let source_size = reader.length;
        let sector_size = if matches!(reader.sector_size(), 512 | 4096) {
            reader.sector_size()
        } else {
            512
        };
        let source_fingerprint_sha256 =
            compute_fingerprint(source_size, sector_size, &mut |at, buf| {
                reader.read_shared(at, buf)
            })?;
        drop(reader);
        let base_file = open_readonly_file(&src.path)?;
        Ok(Self {
            source_key: canonical_or_abs(&src.path),
            source_path: src.path,
            base_file: RefCell::new(base_file),
            source_size,
            virtual_size: source_size,
            sector_size,
            source_fingerprint_sha256,
            operation: operation.to_owned(),
            segments: BTreeMap::new(),
        })
    }

    pub(crate) fn matches_path(&self, path: &Path) -> bool {
        canonical_or_abs(path) == self.source_key
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn set_virtual_len(&mut self, len: u64) {
        if len > self.virtual_size {
            self.virtual_size = len;
        }
    }

    /// Record a write at whole-source byte `abs_offset`, coalescing any overlapping or adjacent
    /// segments so the final overlay stores strictly sorted, disjoint ranges.
    pub(crate) fn write_at(&mut self, abs_offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = abs_offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Invalid("overlay write offset overflow".into()))?;

        let mut merge_start = abs_offset;
        let mut merge_end = end;
        let mut absorbed: Vec<(u64, Vec<u8>)> = Vec::new();

        if let Some((&left_start, left_buf)) = self.segments.range(..=abs_offset).next_back() {
            let left_end = left_start.saturating_add(left_buf.len() as u64);
            if left_end >= abs_offset {
                merge_start = left_start;
                merge_end = merge_end.max(left_end);
                if let Some(buf) = self.segments.remove(&left_start) {
                    absorbed.push((left_start, buf));
                }
            }
        }

        let right_keys: Vec<u64> = self
            .segments
            .range(merge_start..=merge_end)
            .map(|(&k, _)| k)
            .collect();
        for key in right_keys {
            if let Some(buf) = self.segments.remove(&key) {
                let r_end = key.saturating_add(buf.len() as u64);
                merge_end = merge_end.max(r_end);
                absorbed.push((key, buf));
            }
        }

        let merged_len = usize::try_from(merge_end - merge_start)
            .map_err(|_| Error::Invalid("overlay merged segment exceeds memory bounds".into()))?;
        let mut merged = vec![0u8; merged_len];
        for (seg_start, seg_buf) in absorbed {
            let dst_off = (seg_start - merge_start) as usize;
            merged[dst_off..dst_off + seg_buf.len()].copy_from_slice(&seg_buf);
        }
        let write_off = (abs_offset - merge_start) as usize;
        merged[write_off..write_off + data.len()].copy_from_slice(data);

        self.segments.insert(merge_start, merged);
        if end > self.virtual_size {
            self.virtual_size = end;
        }
        Ok(())
    }

    /// Read `out.len()` bytes starting at whole-source byte `abs_offset`, overlaying any staged
    /// writes on top of the strictly read-only base file.
    pub(crate) fn read_at(&self, abs_offset: u64, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let abs_end = abs_offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("overlay read offset overflow".into()))?;
        if abs_end > self.virtual_size {
            return Err(Error::Invalid(format!(
                "read at {abs_offset}..{abs_end} exceeds overlay virtual length {}",
                self.virtual_size
            )));
        }

        let mut cursor = abs_offset;
        let mut first_overlap = None;
        if let Some((&left_start, left_buf)) = self.segments.range(..=abs_offset).next_back()
            && left_start.saturating_add(left_buf.len() as u64) > abs_offset
        {
            first_overlap = Some(left_start);
        }
        let scan_start = first_overlap.unwrap_or(abs_offset);

        for (&seg_start, seg_buf) in self.segments.range(scan_start..abs_end) {
            let seg_end = seg_start.saturating_add(seg_buf.len() as u64);
            if seg_end <= cursor {
                continue;
            }
            if seg_start > cursor {
                let gap_len = (seg_start - cursor) as usize;
                let dst_start = (cursor - abs_offset) as usize;
                self.read_base_or_zero(cursor, &mut out[dst_start..dst_start + gap_len])?;
                cursor = seg_start;
            }
            let ov_end = seg_end.min(abs_end);
            let ov_len = (ov_end - cursor) as usize;
            let dst_start = (cursor - abs_offset) as usize;
            let src_start = (cursor - seg_start) as usize;
            out[dst_start..dst_start + ov_len]
                .copy_from_slice(&seg_buf[src_start..src_start + ov_len]);
            cursor = ov_end;
        }
        if cursor < abs_end {
            let dst_start = (cursor - abs_offset) as usize;
            self.read_base_or_zero(cursor, &mut out[dst_start..])?;
        }
        Ok(())
    }

    fn read_base_or_zero(&self, abs_start: u64, out: &mut [u8]) -> Result<()> {
        if abs_start >= self.source_size {
            out.fill(0);
            return Ok(());
        }
        let abs_end = abs_start
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("overlay base read overflow".into()))?;
        let take = if abs_end <= self.source_size {
            out.len()
        } else {
            (self.source_size - abs_start) as usize
        };
        let mut base = self.base_file.borrow_mut();
        base.seek(SeekFrom::Start(abs_start))?;
        base.read_exact(&mut out[..take])?;
        if take < out.len() {
            out[take..].fill(0);
        }
        Ok(())
    }

    /// Persist all coalesced segments atomically (no-clobber) into `abs_out`.
    pub(crate) fn finish(&self, abs_out: &Path) -> Result<OverlayWriteStats> {
        let parent = abs_out
            .parent()
            .ok_or_else(|| Error::Output("missing parent directory for --shadow-overlay".into()))?;
        if !parent.is_dir() {
            return Err(Error::Output(
                "parent directory for --shadow-overlay must already exist".into(),
            ));
        }
        let mut ranges = Vec::with_capacity(self.segments.len());
        let mut payload_cursor = 0u64;
        let mut payload_hasher = Sha256::new();
        for (&offset, data) in &self.segments {
            let len = data.len() as u64;
            if len == 0 {
                continue;
            }
            ranges.push(OverlayRangeMeta {
                offset,
                length: len,
                payload_offset: payload_cursor,
            });
            payload_hasher.update(data);
            payload_cursor = payload_cursor
                .checked_add(len)
                .ok_or_else(|| Error::Invalid("overlay payload length overflow".into()))?;
        }
        let payload_sha256 = hex_lower(&payload_hasher.finalize());
        let header = OverlayHeader {
            format_version: FORMAT_VERSION,
            created_at: Utc::now().to_rfc3339(),
            operation: self.operation.clone(),
            source_name: source_basename(&self.source_path),
            source_size: self.source_size,
            virtual_size: self.virtual_size,
            sector_size: self.sector_size,
            source_fingerprint_sha256: self.source_fingerprint_sha256.clone(),
            ranges,
            total_changed_bytes: payload_cursor,
            payload_sha256: payload_sha256.clone(),
        };
        let header_json = serde_json::to_vec(&header)?;
        if header_json.len() > MAX_HEADER_BYTES {
            return Err(Error::Invalid("overlay header exceeds size cap".into()));
        }
        let header_len_bytes = (header_json.len() as u32).to_le_bytes();

        let mut file_hasher = Sha256::new();
        file_hasher.update(MAGIC);
        file_hasher.update(header_len_bytes);
        file_hasher.update(&header_json);

        let mut temp = NamedTempFile::new_in(parent)?;
        temp.write_all(MAGIC)?;
        temp.write_all(&header_len_bytes)?;
        temp.write_all(&header_json)?;
        for data in self.segments.values() {
            if !data.is_empty() {
                temp.write_all(data)?;
                file_hasher.update(data);
            }
        }
        temp.as_file_mut().sync_all()?;
        let file_bytes = 12u64 + header_json.len() as u64 + payload_cursor;
        let overlay_sha256 = hex_lower(&file_hasher.finalize());
        let range_count = header.ranges.len();

        temp.persist_noclobber(abs_out).map_err(|e| {
            if e.error.kind() == io::ErrorKind::AlreadyExists {
                Error::Output(format!(
                    "--shadow-overlay target already exists and will not be overwritten: {}",
                    abs_out.display()
                ))
            } else {
                Error::Io(e.error)
            }
        })?;

        Ok(OverlayWriteStats {
            path: abs_out.to_string_lossy().into_owned(),
            file_bytes,
            total_changed_bytes: payload_cursor,
            range_count,
            overlay_sha256,
        })
    }
}

// ---------------------------------------------------------------------------
// Scoped TargetFile routing for part_resize / part_format / fs_write
// ---------------------------------------------------------------------------

thread_local! {
    static ACTIVE_OVERLAY: RefCell<Option<Rc<RefCell<OverlayWriter>>>> = const { RefCell::new(None) };
}

struct ActiveOverlayGuard {
    prev: Option<Rc<RefCell<OverlayWriter>>>,
}

impl Drop for ActiveOverlayGuard {
    fn drop(&mut self) {
        ACTIVE_OVERLAY.with(|slot| {
            *slot.borrow_mut() = self.prev.take();
        });
    }
}

/// Bind `writer` as the active shadow overlay on this thread for the duration of `f`.
/// Any `TargetFile::open_ro`/`open_rw` targeting `writer`'s source path is routed strictly
/// through `writer` without ever opening `--source` read-write.
pub(crate) fn with_active_overlay<R>(
    writer: Rc<RefCell<OverlayWriter>>,
    f: impl FnOnce() -> Result<R>,
) -> Result<R> {
    let prev = ACTIVE_OVERLAY.with(|slot| slot.borrow_mut().replace(writer));
    let _guard = ActiveOverlayGuard { prev };
    f()
}

fn matching_active_overlay(path: &Path) -> Option<Rc<RefCell<OverlayWriter>>> {
    ACTIVE_OVERLAY.with(|slot| {
        let borrowed = slot.borrow();
        let writer = borrowed.as_ref()?;
        writer.borrow().matches_path(path).then(|| writer.clone())
    })
}

/// Random-access handle backed either by an OS [`File`] or an active [`OverlayWriter`].
pub(crate) enum TargetFile {
    Raw(File),
    Shadow(Rc<RefCell<OverlayWriter>>),
}

impl TargetFile {
    pub(crate) fn open_ro(path: &Path) -> Result<Self> {
        if let Some(writer) = matching_active_overlay(path) {
            return Ok(Self::Shadow(writer));
        }
        Ok(Self::Raw(OpenOptions::new().read(true).open(path)?))
    }

    pub(crate) fn open_rw(path: &Path) -> Result<Self> {
        if let Some(writer) = matching_active_overlay(path) {
            return Ok(Self::Shadow(writer));
        }
        Ok(Self::Raw(
            OpenOptions::new().read(true).write(true).open(path)?,
        ))
    }

    pub(crate) fn file_len(&self) -> Result<u64> {
        match self {
            Self::Raw(file) => Ok(file.metadata()?.len()),
            Self::Shadow(writer) => Ok(writer.borrow().virtual_size()),
        }
    }

    pub(crate) fn is_regular_file(&self) -> Result<bool> {
        match self {
            Self::Raw(file) => Ok(file.metadata()?.is_file()),
            Self::Shadow(_) => Ok(true),
        }
    }

    pub(crate) fn set_len(&mut self, len: u64) -> Result<()> {
        match self {
            Self::Raw(file) => {
                file.set_len(len)?;
                Ok(())
            }
            Self::Shadow(writer) => {
                writer.borrow_mut().set_virtual_len(len);
                Ok(())
            }
        }
    }

    pub(crate) fn read_exact_at(&mut self, buf: &mut [u8], at: u64) -> Result<()> {
        match self {
            Self::Raw(file) => {
                file.seek(SeekFrom::Start(at))?;
                file.read_exact(buf)?;
                Ok(())
            }
            Self::Shadow(writer) => writer.borrow().read_at(at, buf),
        }
    }

    pub(crate) fn write_all_at(&mut self, data: &[u8], at: u64) -> Result<()> {
        match self {
            Self::Raw(file) => {
                file.seek(SeekFrom::Start(at))?;
                file.write_all(data)?;
                Ok(())
            }
            Self::Shadow(writer) => writer.borrow_mut().write_at(at, data),
        }
    }

    pub(crate) fn sync_all(&mut self) -> Result<()> {
        match self {
            Self::Raw(file) => {
                file.sync_all()?;
                Ok(())
            }
            Self::Shadow(_) => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Public inspection, apply, and rollback operations
// ---------------------------------------------------------------------------

/// Inspect an `NFOVL001` overlay file against `source_path` strictly read-only.
/// Refuses mismatched source size or identity with `OVERLAY_SOURCE_MISMATCH` (exit 20).
pub(crate) fn inspect_overlay(
    source_path: &Path,
    overlay_path: &Path,
) -> Result<OverlayInspectReport> {
    let (src, base_reader) = Selection::open_all(source_path)?;
    let _ = src.access();
    let overlay = OverlayReader::open(overlay_path)?;
    overlay.verify_source(&base_reader)?;
    let header = overlay.header();
    let mut warnings = src.warnings();
    warnings.extend(base_reader.container_warnings().iter().cloned());
    if header.ranges.is_empty() {
        warnings.push("OVERLAY_EMPTY: overlay contains 0 modified byte ranges.".into());
    }
    Ok(OverlayInspectReport {
        overlay_path: overlay.path.to_string_lossy().into_owned(),
        format_version: header.format_version,
        created_at: header.created_at.clone(),
        operation: header.operation.clone(),
        source_name: header.source_name.clone(),
        source_size: header.source_size,
        virtual_size: header.virtual_size,
        sector_size: header.sector_size,
        source_fingerprint_sha256: header.source_fingerprint_sha256.clone(),
        source_matches: true,
        range_count: header.ranges.len(),
        total_changed_bytes: header.total_changed_bytes,
        payload_sha256: header.payload_sha256.clone(),
        overlay_sha256: overlay.overlay_sha256().to_owned(),
        ranges: format_ranges(&header.ranges, header.sector_size),
        warnings,
    })
}

fn resolve_apply_mode(source_path: &Path, opts: &OverlayApplyOptions, verb: &str) -> Result<bool> {
    if opts.agent && (opts.allow_write || opts.confirm_source.is_some()) {
        return Err(Error::AgentOverride);
    }
    if opts.dry_run {
        return Ok(false);
    }
    match (opts.allow_write, opts.confirm_source.as_deref()) {
        (false, None) => Ok(false),
        (true, None) | (false, Some(_)) => Err(Error::Usage(format!(
            "overlay {verb} requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE> (omit both for --dry-run)"
        ))),
        (true, Some(given)) => {
            if given.as_os_str() != source_path.as_os_str() {
                return Err(Error::Usage(format!(
                    "overlay {verb} requires --i-understand-this-erases to repeat the exact spelling of --source ({})",
                    source_path.display()
                )));
            }
            Ok(true)
        }
    }
}

fn apply_overlay_inner(
    source_path: &Path,
    overlay_path: &Path,
    opts: &OverlayApplyOptions,
    verb: &str,
) -> Result<OverlayApplyReport> {
    let do_write = resolve_apply_mode(source_path, opts, verb)?;
    if crate::disk::remote::is_remote_url(source_path) {
        return Err(Error::RemoteReadOnly(format!(
            "REMOTE_SOURCE_READONLY: overlay {verb} cannot modify remote HTTP/HTTPS source {}",
            source_path.display()
        )));
    }
    crate::part::refuse_readonly_container(source_path)?;

    let (src, base_reader) = Selection::open_all(source_path)?;
    let overlay = OverlayReader::open(overlay_path)?;
    overlay.verify_source(&base_reader)?;
    let header = overlay.header().clone();
    let ranges_report = format_ranges(&header.ranges, header.sector_size);
    let mut warnings = src.warnings();

    if !do_write {
        return Ok(OverlayApplyReport {
            mode: "dry_run".into(),
            applied: false,
            dry_run: true,
            overlay_path: overlay_path.to_string_lossy().into_owned(),
            source_path: src.path.to_string_lossy().into_owned(),
            format_version: header.format_version,
            range_count: header.ranges.len(),
            total_changed_bytes: header.total_changed_bytes,
            bytes_written: 0,
            bytes_written_to_source: 0,
            backup_path: None,
            overlay_sha256: overlay.overlay_sha256().to_owned(),
            post_source_fingerprint_sha256: None,
            ranges: ranges_report,
            kernel_notified: false,
            notice: format!(
                "Dry run completed (0 bytes written to source). Re-run with --allow-write --i-understand-this-erases {} to apply.",
                source_path.display()
            ),
            warnings,
        });
    }

    let meta = fs::symlink_metadata(&src.path)?;
    if meta.file_type().is_symlink() {
        return Err(Error::Output(format!(
            "refusing to apply overlay through symlink {}",
            src.path.display()
        )));
    }
    let is_block = is_block_device(&meta);
    if is_block {
        crate::part::refuse_system_disk(&src.path)?;
    }
    let access = src.access()?;
    if access != Access::Unmounted || src.mounted() {
        return Err(Error::Live(format!(
            "LIVE_SOURCE: refusing to apply overlay to mounted source {} (even read-only). Unmount it first.",
            src.path.display()
        )));
    }
    if base_reader.volume_format().is_some() {
        return Err(Error::Output(
            "READONLY_CONTAINER: cannot apply an overlay directly to an encrypted, LVM2, or mdadm RAID volume"
                .into(),
        ));
    }
    if header.virtual_size > base_reader.source_length() && is_block {
        return Err(source_mismatch(format!(
            "overlay virtual_size ({}) exceeds block device length ({})",
            header.virtual_size,
            base_reader.source_length()
        )));
    }

    if header.ranges.is_empty() && header.virtual_size == header.source_size {
        warnings.push("OVERLAY_EMPTY: overlay contains 0 modified byte ranges.".into());
        return Ok(OverlayApplyReport {
            mode: "applied".into(),
            applied: false,
            dry_run: false,
            overlay_path: overlay_path.to_string_lossy().into_owned(),
            source_path: src.path.to_string_lossy().into_owned(),
            format_version: header.format_version,
            range_count: 0,
            total_changed_bytes: 0,
            bytes_written: 0,
            bytes_written_to_source: 0,
            backup_path: None,
            overlay_sha256: overlay.overlay_sha256().to_owned(),
            post_source_fingerprint_sha256: Some(header.source_fingerprint_sha256.clone()),
            ranges: ranges_report,
            kernel_notified: false,
            notice: "Overlay contained no modified ranges; 0 bytes written to source.".into(),
            warnings,
        });
    }

    let post_fp = overlay.compute_post_fingerprint(&base_reader)?;
    let backup_path_used = if opts.no_backup {
        None
    } else {
        let bp = opts
            .backup
            .clone()
            .unwrap_or_else(|| default_backup_path(&src.path, is_block));
        let abs_bp = std::path::absolute(&bp)?;
        if !is_block && canonical_or_abs(&src.path) == canonical_or_abs(&abs_bp) {
            return Err(Error::Output(
                "overlay rollback backup path cannot be the same as the source".into(),
            ));
        }
        let parent = abs_bp.parent().ok_or_else(|| {
            Error::Output("missing parent directory for overlay rollback backup".into())
        })?;
        if !parent.is_dir() {
            return Err(Error::Output(
                "parent directory for overlay rollback backup must already exist".into(),
            ));
        }
        overlay.write_rollback_backup(&src.path, &base_reader, &abs_bp, &post_fp)?;
        Some(bp)
    };
    drop(base_reader);

    src.recheck()?;
    let access_after = src.access()?;
    if access_after != Access::Unmounted || src.mounted() {
        return Err(Error::Live(format!(
            "LIVE_SOURCE: source {} became mounted before overlay write; aborting.",
            src.path.display()
        )));
    }

    let mut file = open_rw_target(&src.path, is_block)?;
    if header.virtual_size > header.source_size {
        file.set_len(header.virtual_size)?;
    }
    let mut buf = vec![0u8; STREAM_CHUNK];
    let mut bytes_written = 0u64;
    for r in &header.ranges {
        let mut left = r.length;
        let mut payload_off = r.payload_offset;
        let mut target_off = r.offset;
        while left > 0 {
            let take = left.min(buf.len() as u64) as usize;
            overlay.read_payload_exact(payload_off, &mut buf[..take])?;
            file.seek(SeekFrom::Start(target_off))?;
            file.write_all(&buf[..take])?;
            bytes_written = bytes_written.saturating_add(take as u64);
            payload_off = payload_off
                .checked_add(take as u64)
                .ok_or_else(|| Error::Invalid("overlay payload offset overflow".into()))?;
            target_off = target_off
                .checked_add(take as u64)
                .ok_or_else(|| Error::Invalid("overlay target offset overflow".into()))?;
            left -= take as u64;
        }
    }
    file.sync_all()?;

    Ok(OverlayApplyReport {
        mode: if verb == "rollback" {
            "rolled_back".into()
        } else {
            "applied".into()
        },
        applied: true,
        dry_run: false,
        overlay_path: overlay_path.to_string_lossy().into_owned(),
        source_path: src.path.to_string_lossy().into_owned(),
        format_version: header.format_version,
        range_count: header.ranges.len(),
        total_changed_bytes: header.total_changed_bytes,
        bytes_written,
        bytes_written_to_source: bytes_written,
        backup_path: backup_path_used.map(|p| p.to_string_lossy().into_owned()),
        overlay_sha256: overlay.overlay_sha256().to_owned(),
        post_source_fingerprint_sha256: Some(post_fp),
        ranges: ranges_report,
        kernel_notified: false,
        notice: DISK_ONLY_NOTICE.into(),
        warnings,
    })
}

/// Preview or safely commit a verified `NFOVL001` overlay onto `source_path`.
pub(crate) fn apply_overlay(
    source_path: &Path,
    overlay_path: &Path,
    opts: &OverlayApplyOptions,
) -> Result<OverlayApplyReport> {
    apply_overlay_inner(source_path, overlay_path, opts, "apply")
}

/// Preview or revert changes recorded in a `.nfovlbak` rollback backup created by `overlay apply`.
pub(crate) fn rollback_overlay(
    source_path: &Path,
    backup_path: &Path,
    opts: &OverlayApplyOptions,
) -> Result<OverlayApplyReport> {
    apply_overlay_inner(source_path, backup_path, opts, "rollback")
}

// ---------------------------------------------------------------------------
// CLI definitions & entry point
// ---------------------------------------------------------------------------

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct OverlayArgs {
    #[cfg_attr(feature = "cli", command(subcommand))]
    pub command: OverlayCmd,
}

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub(crate) enum OverlayCmd {
    /// Inspect an NFOVL001 overlay file and verify it matches --source (strictly read-only).
    Inspect(OverlayInspectArgs),
    /// Preview (default --dry-run) or safely commit a verified overlay onto --source with rollback backup.
    Apply(OverlayApplyArgs),
    /// Preview (default --dry-run) or restore original pre-patch bytes from a .nfovlbak rollback backup.
    Rollback(OverlayRollbackArgs),
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct OverlayInspectArgs {
    /// Base raw disk, partition, or image file that the overlay targets (opened read-only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Path to the NFOVL001 shadow overlay (or .nfovlbak rollback backup) file.
    #[cfg_attr(feature = "cli", arg(long))]
    pub overlay: PathBuf,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct OverlayApplyArgs {
    /// Target unmounted raw disk, partition, or raw `.img` file.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Verified NFOVL001 shadow overlay file to preview or apply.
    #[cfg_attr(feature = "cli", arg(long))]
    pub overlay: PathBuf,
    /// Report planned byte ranges without writing any bytes to --source (default).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: authorize writing overlay patches to --source. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: confirm the write by repeating the exact spelling of --source.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "EXACT_SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Explicit path for the reversible `.nfovlbak` rollback backup (defaults to sibling file).
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub backup: Option<PathBuf>,
    /// Skip saving the automatic `.nfovlbak` rollback backup before applying.
    #[cfg_attr(feature = "cli", arg(long))]
    pub no_backup: bool,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct OverlayRollbackArgs {
    /// Target unmounted raw disk, partition, or raw `.img` file to revert.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Path to the `.nfovlbak` rollback backup saved by `necrofs overlay apply`.
    #[cfg_attr(feature = "cli", arg(long, alias = "overlay"))]
    pub backup: PathBuf,
    /// Report planned rollback byte ranges without writing any bytes to --source (default).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: authorize restoring backup bytes to --source. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: confirm rollback by repeating the exact spelling of --source.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "EXACT_SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Skip saving a second rollback backup while reverting.
    #[cfg_attr(feature = "cli", arg(long))]
    pub no_backup: bool,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg(feature = "cli")]
pub(crate) fn run(args: OverlayArgs, output: Output) -> Result<()> {
    match args.command {
        OverlayCmd::Inspect(a) => {
            let report = inspect_overlay(&a.source, &a.overlay)?;
            if a.json || output.agent {
                return output.report(&report);
            }
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "overlay inspect: {} (v{}, op={}, ranges={}, changed_bytes={}, source_matches={})",
                report.overlay_path,
                report.format_version,
                report.operation,
                report.range_count,
                report.total_changed_bytes,
                report.source_matches
            )?;
            writeln!(
                out,
                "  source_size={} B, virtual_size={} B, sector_size={} B, overlay_sha256={}",
                report.source_size, report.virtual_size, report.sector_size, report.overlay_sha256
            )?;
            for r in &report.ranges {
                writeln!(
                    out,
                    "  range [{}..{}) ({} B, sector {} count {})",
                    r.offset, r.end, r.length, r.start_sector, r.sector_count
                )?;
            }
            for w in &report.warnings {
                writeln!(out, "Warning: {w}")?;
            }
            Ok(())
        }
        OverlayCmd::Apply(a) => {
            let report = apply_overlay(
                &a.source,
                &a.overlay,
                &OverlayApplyOptions {
                    dry_run: a.dry_run,
                    allow_write: a.allow_write,
                    confirm_source: a.i_understand_this_erases,
                    backup: a.backup,
                    no_backup: a.no_backup,
                    agent: output.agent,
                },
            )?;
            emit_apply_report(&report, a.json, output)
        }
        OverlayCmd::Rollback(a) => {
            let report = rollback_overlay(
                &a.source,
                &a.backup,
                &OverlayApplyOptions {
                    dry_run: a.dry_run,
                    allow_write: a.allow_write,
                    confirm_source: a.i_understand_this_erases,
                    backup: None,
                    no_backup: a.no_backup,
                    agent: output.agent,
                },
            )?;
            emit_apply_report(&report, a.json, output)
        }
    }
}

#[cfg(feature = "cli")]
fn emit_apply_report(report: &OverlayApplyReport, json: bool, output: Output) -> Result<()> {
    if json || output.agent {
        return output.report(report);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "overlay ({}, applied={}): {} -> {} (ranges={}, bytes_written_to_source={}, kernel_notified={})",
        report.mode,
        report.applied,
        report.overlay_path,
        report.source_path,
        report.range_count,
        report.bytes_written_to_source,
        report.kernel_notified
    )?;
    if let Some(ref bp) = report.backup_path {
        writeln!(out, "  rollback backup: {bp}")?;
    }
    for r in &report.ranges {
        writeln!(
            out,
            "  [{}..{}) ({} B, sector {} count {})",
            r.offset, r.end, r.length, r.start_sector, r.sector_count
        )?;
    }
    for w in &report.warnings {
        writeln!(out, "Warning: {w}")?;
    }
    writeln!(out, "{}", report.notice)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_file(path: &Path) -> String {
        hex_lower(&Sha256::digest(fs::read(path).unwrap()))
    }

    #[test]
    fn writer_coalesces_overlapping_and_adjacent_segments_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("disk.img");
        let ovl = dir.path().join("patch.ovl");
        let mut original = vec![0x11u8; 8192];
        original[4096..].fill(0x22);
        fs::write(&src, &original).unwrap();
        let orig_sha = sha256_file(&src);

        let mut writer = OverlayWriter::open_source(&src, "unit_test").unwrap();
        writer.write_at(100, b"hello").unwrap();
        // Adjacent write merges cleanly into [100..111).
        writer.write_at(105, b" world").unwrap();
        // Overlapping write spanning across prior segment merges into [98..115).
        writer.write_at(98, b"XXhello_world!YYY").unwrap();
        // Separate segment.
        writer.write_at(4096, b"TAIL").unwrap();

        let mut peek = vec![0u8; 32];
        writer.read_at(96, &mut peek).unwrap();
        assert_eq!(&peek[..2], &[0x11, 0x11]);
        assert_eq!(&peek[2..19], b"XXhello_world!YYY");
        assert_eq!(&peek[19..], &[0x11; 13]);

        let stats = writer.finish(&ovl).unwrap();
        assert_eq!(stats.range_count, 2);
        assert_eq!(stats.total_changed_bytes, 17 + 4);
        assert_eq!(sha256_file(&src), orig_sha);

        let inspected = inspect_overlay(&src, &ovl).unwrap();
        assert_eq!(inspected.format_version, 1);
        assert_eq!(inspected.range_count, 2);
        assert_eq!(inspected.total_changed_bytes, 21);
        assert!(inspected.source_matches);

        // Apply dry-run leaves source untouched.
        let dry = apply_overlay(
            &src,
            &ovl,
            &OverlayApplyOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!dry.applied);
        assert_eq!(dry.bytes_written_to_source, 0);
        assert_eq!(sha256_file(&src), orig_sha);

        // Apply with rollback backup.
        let bak = dir.path().join("rollback.nfovlbak");
        let applied = apply_overlay(
            &src,
            &ovl,
            &OverlayApplyOptions {
                allow_write: true,
                confirm_source: Some(src.clone()),
                backup: Some(bak.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(applied.applied);
        assert_eq!(applied.bytes_written_to_source, 21);
        assert!(!applied.kernel_notified);
        let patched = fs::read(&src).unwrap();
        assert_eq!(&patched[98..115], b"XXhello_world!YYY");
        assert_eq!(&patched[4096..4100], b"TAIL");

        // Re-applying same overlay to patched source is refused (OVERLAY_SOURCE_MISMATCH, exit 20).
        let err = apply_overlay(
            &src,
            &ovl,
            &OverlayApplyOptions {
                allow_write: true,
                confirm_source: Some(src.clone()),
                no_backup: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), 20);
        assert!(err.to_string().contains("OVERLAY_SOURCE_MISMATCH"));

        // Rollback restores original bytes identically.
        let rolled = rollback_overlay(
            &src,
            &bak,
            &OverlayApplyOptions {
                allow_write: true,
                confirm_source: Some(src.clone()),
                no_backup: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rolled.applied);
        assert_eq!(sha256_file(&src), orig_sha);
    }

    #[test]
    fn corrupt_overlay_and_mismatched_source_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.img");
        let other = dir.path().join("b.img");
        let ovl = dir.path().join("a.ovl");
        fs::write(&src, vec![0xAAu8; 4096]).unwrap();
        fs::write(&other, vec![0xBBu8; 4096]).unwrap();

        let mut writer = OverlayWriter::open_source(&src, "test").unwrap();
        writer.write_at(0, b"FIX!").unwrap();
        writer.finish(&ovl).unwrap();

        // Mismatched source refused by inspect and apply.
        let err = inspect_overlay(&other, &ovl).unwrap_err();
        assert_eq!(err.code(), 20);
        assert!(err.to_string().contains("OVERLAY_SOURCE_MISMATCH"));

        let err = apply_overlay(
            &other,
            &ovl,
            &OverlayApplyOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), 20);

        // Agent mode refuses write flags (HUMAN_REQUIRED, exit 22).
        let err = apply_overlay(
            &src,
            &ovl,
            &OverlayApplyOptions {
                allow_write: true,
                confirm_source: Some(src.clone()),
                agent: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), 22);
        assert_eq!(err.key(), "HUMAN_REQUIRED");

        // Bit-flipped payload rejected via SHA-256 verification.
        let mut raw = fs::read(&ovl).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(&ovl, raw).unwrap();
        assert!(OverlayReader::open(&ovl).is_err());
    }
}
