//! Pure-Rust, zero-GPL-source read-only readers for ISO 9660 (+ Joliet + Rock Ridge)
//! and ECMA-167 / OSTA UDF 2.60 volumes.
//!
//! Zero GPL source code was consulted and zero new external crates were added.

pub(crate) mod app;
pub(crate) mod iso9660;
pub(crate) mod udf;

use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use serde::Serialize;

/// Bounded positional read abstraction shared by ISO 9660 and UDF parsers.
pub(crate) trait Media {
    fn len(&self) -> u64;
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()>;
    fn impaired(&self) -> bool;
}

impl Media for BlockReader {
    fn len(&self) -> u64 {
        self.length
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        BlockReader::read(self, at, out)
    }

    fn impaired(&self) -> bool {
        BlockReader::impaired(self)
    }
}

/// Shared media wrapper for read-only `&BlockReader` probes and integrity checks.
pub(crate) struct SharedReader<'a>(pub(crate) &'a BlockReader);

impl Media for SharedReader<'_> {
    fn len(&self) -> u64 {
        self.0.length
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.0.read_shared(at, out)
    }

    fn impaired(&self) -> bool {
        self.0.impaired()
    }
}

pub(crate) fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

pub(crate) fn read_vec(media: &mut impl Media, at: u64, len: u64, max_len: u64) -> Result<Vec<u8>> {
    if len > max_len {
        return Err(invalid(format!(
            "optical volume read {len} exceeds safety bound {max_len}"
        )));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("optical volume offset overflow"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "optical volume read [{at}..{end}) exceeds source length {}",
            media.len()
        )));
    }
    let size = usize::try_from(len).map_err(|_| invalid("optical read length overflows usize"))?;
    let mut buf = vec![0u8; size];
    if size > 0 {
        media.read(at, &mut buf)?;
    }
    Ok(buf)
}

/// Sanitize one path component so untrusted names cannot inject path traversal.
pub(crate) fn sanitize_component(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|&c| c != '\0' && c != '/' && c != '\\')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "unnamed".into()
    } else {
        trimmed.to_owned()
    }
}

/// One live entry reported by `inspect --live-tree` on ISO 9660 or UDF.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveEntry {
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub crtime: i64,
    pub sha256: Option<String>,
    pub problem: Option<String>,
}

/// Probe whether `media_len` + `read` holds a UDF volume (checked before ISO 9660 for hybrid discs).
pub(crate) fn probe_udf_at(
    media_len: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Option<()>,
) -> Option<Option<String>> {
    // Check Volume Recognition Sequence starting at byte 32768 (sector 16 of 2048 B).
    let mut saw_nsr = false;
    let mut sec = [0u8; 2048];
    for i in 0..16u64 {
        let off = 32768 + i * 2048;
        if off + 2048 > media_len {
            break;
        }
        if read(off, &mut sec).is_none() {
            break;
        }
        let id = &sec[1..6];
        if id == b"NSR02" || id == b"NSR03" {
            saw_nsr = true;
            break;
        }
        if id == b"TEA01" {
            break;
        }
        if i == 0 && id != b"BEA01" && id != b"CD001" {
            break;
        }
    }
    if !saw_nsr {
        return None;
    }
    // Confirm an Anchor Volume Descriptor Pointer (tag id 2) exists at LBA 256 (2048 B or 512 B).
    let mut tag = [0u8; 16];
    for bs in [2048u64, 512, 4096] {
        let avdp = 256 * bs;
        if avdp + 16 <= media_len
            && read(avdp, &mut tag).is_some()
            && u16::from_le_bytes([tag[0], tag[1]]) == 2
            && udf::tag_checksum_ok(&tag)
        {
            return Some(None);
        }
    }
    None
}

/// Probe whether `media_len` + `read` holds an ISO 9660 Primary Volume Descriptor at sector 16.
pub(crate) fn probe_iso_at(
    media_len: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Option<()>,
) -> Option<Option<String>> {
    if media_len < 32768 + 2048 {
        return None;
    }
    let mut pvd = [0u8; 2048];
    read(32768, &mut pvd)?;
    if pvd[0] == 1 && &pvd[1..6] == b"CD001" && pvd[6] == 1 {
        let raw = &pvd[40..72];
        let label = String::from_utf8_lossy(raw).trim().to_owned();
        let label = (!label.is_empty()).then_some(label);
        return Some(label);
    }
    None
}

/// Convert calendar date/time (UTC + optional signed minute offset) to Unix seconds.
pub(crate) fn calendar_to_unix(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    tz_minutes: i32,
) -> i64 {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return 0;
    }
    // Howard Hinnant civil-from-days inverse (pure integer, no panics).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days.saturating_mul(86_400)
        .saturating_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
        .saturating_sub(i64::from(tz_minutes) * 60)
}
