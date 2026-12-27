//! Automatic pre-write partition table backup and exact rollback (`.nfpart`).
//!
//! File format:
//! - Bytes `0..8`: magic `b"NFPART01"`
//! - Bytes `8..12`: little-endian `u32` JSON header length (capped at 1 MiB)
//! - Bytes `12..12 + header_len`: UTF-8 JSON [`BackupHeader`]
//! - Remaining bytes: raw concatenated sector payloads matching `header.ranges`
//!
//! Backups are always created with non-clobbering semantics (`create_new(true)` + `O_NOFOLLOW`).

use super::SectorWrite;
use crate::error::{Error, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) const MAGIC: &[u8; 8] = b"NFPART01";
const MAX_HEADER_BYTES: usize = 1 << 20;
const MAX_TOTAL_BACKUP_BYTES: u64 = 16 << 20;
const DEFAULT_TABLE_SECTORS: u64 = 34;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct BackupRange {
    pub offset: u64,
    pub length: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct BackupHeader {
    pub schema: u32,
    pub created_at: String,
    pub target_name: String,
    pub disk_size: u64,
    pub sector_size: u32,
    pub ranges: Vec<BackupRange>,
    pub payload_sha256: String,
}

/// Validated backup loaded from disk, ready to restore exact bytes.
pub(crate) struct LoadedBackup {
    pub header: BackupHeader,
    pub writes: Vec<SectorWrite>,
}

/// Merge and bound byte ranges to back up (always includes LBA 0..34 and last 34 sectors).
pub(crate) fn default_ranges(
    disk_size: u64,
    sector_size: u32,
    extra: &[(u64, u64)],
) -> Vec<BackupRange> {
    let sec = u64::from(sector_size.max(512));
    let span = DEFAULT_TABLE_SECTORS.saturating_mul(sec);
    let mut raw: Vec<(u64, u64)> = Vec::new();
    let head_len = disk_size.min(span);
    if head_len > 0 {
        raw.push((0, head_len));
    }
    if disk_size > head_len {
        let tail_start = disk_size.saturating_sub(span).max(head_len);
        raw.push((tail_start, disk_size - tail_start));
    }
    for &(off, len) in extra {
        if len > 0 && off < disk_size {
            raw.push((off, len.min(disk_size - off)));
        }
    }
    raw.sort_unstable();
    let mut merged: Vec<BackupRange> = Vec::new();
    for (offset, length) in raw {
        let end = offset.saturating_add(length);
        if let Some(last) = merged.last_mut() {
            let last_end = last.offset.saturating_add(last.length);
            if offset <= last_end {
                last.length = last_end.max(end) - last.offset;
                continue;
            }
        }
        merged.push(BackupRange { offset, length });
    }
    merged
}

/// Choose a safe default backup filename that does not collide with existing files.
///
/// - For regular image files: sibling `<target>.part-backup-<timestamp>.nfpart`
/// - For block devices: current directory `necrofs-part-backup-<name>-<timestamp>.nfpart`
pub(crate) fn default_path(target: &Path, is_block: bool) -> PathBuf {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let base_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "disk".into());
    let (dir, stem) = if is_block {
        (
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            format!("necrofs-part-backup-{base_name}-{ts}"),
        )
    } else {
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        (
            parent.to_path_buf(),
            format!("{base_name}.part-backup-{ts}"),
        )
    };
    let candidate = dir.join(format!("{stem}.nfpart"));
    if !candidate.exists() {
        return candidate;
    }
    for n in 1u32..10_000 {
        let numbered = dir.join(format!("{stem}-{n}.nfpart"));
        if !numbered.exists() {
            return numbered;
        }
    }
    candidate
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
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::Output(format!(
                "backup file {} already exists and will not be overwritten",
                path.display()
            ))
        } else {
            Error::Io(e)
        }
    })
}

/// Read the original partition-table sectors from `read_at` and write a verified `.nfpart` backup.
pub(crate) fn save(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    target: &Path,
    disk_size: u64,
    sector_size: u32,
    extra_ranges: &[(u64, u64)],
    backup_path: &Path,
) -> Result<BackupHeader> {
    let ranges = default_ranges(disk_size, sector_size, extra_ranges);
    let total_payload: u64 = ranges.iter().try_fold(0u64, |acc, r| {
        acc.checked_add(r.length)
            .ok_or_else(|| Error::Invalid("backup payload size overflow".into()))
    })?;
    if total_payload > MAX_TOTAL_BACKUP_BYTES {
        return Err(Error::Invalid(format!(
            "backup payload ({total_payload} bytes) exceeds safety cap ({MAX_TOTAL_BACKUP_BYTES} bytes)"
        )));
    }
    let mut hasher = Sha256::new();
    let mut payload = Vec::with_capacity(total_payload as usize);
    for r in &ranges {
        let mut buf = vec![0u8; r.length as usize];
        read_at(r.offset, &mut buf)?;
        hasher.update(&buf);
        payload.extend_from_slice(&buf);
    }
    let target_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| target.to_string_lossy().into_owned());
    let header = BackupHeader {
        schema: 1,
        created_at: Utc::now().to_rfc3339(),
        target_name,
        disk_size,
        sector_size,
        ranges,
        payload_sha256: format!("{:x}", hasher.finalize()),
    };
    let header_json = serde_json::to_vec(&header)?;
    if header_json.len() > MAX_HEADER_BYTES {
        return Err(Error::Invalid("backup header exceeds size cap".into()));
    }
    let header_len = header_json.len() as u32;
    let mut file = create_new_nofollow(backup_path)?;
    file.write_all(MAGIC)?;
    file.write_all(&header_len.to_le_bytes())?;
    file.write_all(&header_json)?;
    file.write_all(&payload)?;
    file.sync_all()?;
    Ok(header)
}

/// Read, verify magic/checksum/bounds/disk-size, and convert a `.nfpart` file into sector writes.
pub(crate) fn load_and_verify(backup_path: &Path, target_disk_size: u64) -> Result<LoadedBackup> {
    let meta = fs::metadata(backup_path)?;
    if !meta.is_file() {
        return Err(Error::Invalid(format!(
            "backup {} is not a regular file",
            backup_path.display()
        )));
    }
    if meta.len() > MAX_TOTAL_BACKUP_BYTES + MAX_HEADER_BYTES as u64 + 12 {
        return Err(Error::Invalid(format!(
            "backup {} exceeds maximum allowed size",
            backup_path.display()
        )));
    }
    let bytes = fs::read(backup_path)?;
    if bytes.len() < 12 || &bytes[..8] != MAGIC {
        return Err(Error::Invalid(format!(
            "backup {} has an invalid magic header (expected NFPART01)",
            backup_path.display()
        )));
    }
    let header_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if header_len == 0 || header_len > MAX_HEADER_BYTES {
        return Err(Error::Invalid("backup header length out of bounds".into()));
    }
    let payload_start = 12usize
        .checked_add(header_len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| Error::Invalid("backup file is truncated inside header".into()))?;
    let header: BackupHeader = serde_json::from_slice(&bytes[12..payload_start])
        .map_err(|e| Error::Invalid(format!("corrupt backup header JSON: {e}")))?;
    if header.schema != 1 {
        return Err(Error::Invalid(format!(
            "unsupported backup schema version {}",
            header.schema
        )));
    }
    if header.disk_size != target_disk_size {
        return Err(Error::Invalid(format!(
            "backup disk size ({} bytes) does not match target disk size ({target_disk_size} bytes); refusing to restore",
            header.disk_size
        )));
    }
    let mut expected_payload_len = 0u64;
    let mut prev_end = 0u64;
    for r in &header.ranges {
        let end = r
            .offset
            .checked_add(r.length)
            .ok_or_else(|| Error::Invalid("backup range overflow".into()))?;
        if r.length == 0 || end > header.disk_size || r.offset < prev_end {
            return Err(Error::Invalid(
                "backup ranges are overlapping, empty, or out of bounds".into(),
            ));
        }
        prev_end = end;
        expected_payload_len = expected_payload_len
            .checked_add(r.length)
            .ok_or_else(|| Error::Invalid("backup payload length overflow".into()))?;
    }
    let payload = &bytes[payload_start..];
    if payload.len() as u64 != expected_payload_len {
        return Err(Error::Invalid(format!(
            "backup payload length mismatch: expected {expected_payload_len} bytes, found {} bytes",
            payload.len()
        )));
    }
    let actual_sha = format!("{:x}", Sha256::digest(payload));
    if actual_sha != header.payload_sha256 {
        return Err(Error::Invalid(format!(
            "backup checksum mismatch: header says {}, computed {actual_sha}",
            header.payload_sha256
        )));
    }
    let mut writes = Vec::with_capacity(header.ranges.len());
    let mut cursor = 0usize;
    for r in &header.ranges {
        let len = r.length as usize;
        let slice = payload[cursor..cursor + len].to_vec();
        cursor += len;
        writes.push(SectorWrite {
            offset: r.offset,
            bytes: slice,
            label: format!(
                "Restore backup range [{}..{})",
                r.offset,
                r.offset + r.length
            ),
        });
    }
    Ok(LoadedBackup { header, writes })
}
