//! Pure-Rust mount-free writer for NTFS 3.x volumes (`put`, `mkdir`, `rm`).
//!
//! Built solely from public NTFS on-disk format documentation (boot sector, MFT `FILE` records
//! with Update Sequence Array fixups, resident / non-resident attributes and runlists, `$I30`
//! B-tree indexes with `$UpCase` file-name collation, `$Bitmap`, `$MFT:$BITMAP`, `$MFTMirr`).
//!
//! Safety model:
//! - Every byte that would be written is computed first; any refusal leaves the volume untouched
//!   (0 bytes written).
//! - Refuses BitLocker, dirty `$Volume`, a `$LogFile` restart area that is not clean
//!   (`DIRTY_FILESYSTEM`), EFS-encrypted targets/parents, attribute-list records, reparse points,
//!   and hard-linked targets (`UNSUPPORTED_FEATURE`).
//! - Grows `$MFT` in place (consuming allocated tail slots first, then appending contiguous or
//!   free clusters and extending `$MFT:$BITMAP` as needed), refusing with `NTFS_MFT_FULL` when no
//!   space remains or record 0 cannot fit the updated runlist/bitmap without an `$ATTRIBUTE_LIST`.
//! - Supports full `$I30` B-tree growth and shrinkage: promotes resident `$INDEX_ROOT` into
//!   `$INDEX_ALLOCATION` + `$BITMAP:$I30`, splits full leaf and internal `INDX` blocks (including
//!   splitting `$INDEX_ROOT` to add tree levels), reuses cleared `$BITMAP:$I30` slots or extends
//!   `$INDEX_ALLOCATION` (and promotes resident `$BITMAP:$I30` if needed), and rebalances/merges
//!   emptied `INDX` blocks on removal. Refuses with `NTFS_INDEX_SPLIT_UNSUPPORTED` only when the
//!   record cannot hold `$INDEX_ALLOCATION`/`$BITMAP` or the root split without an
//!   `$ATTRIBUTE_LIST`.
//! - Records 0..`$MFTMirr` size that change are mirrored to `$MFTMirr`.

use super::{FsOp, FsWritePlan, format_fs_path};
use crate::error::{Error, Result};
use crate::fs_ntfs::layout::{BootGeometry, is_bitlocker, parse_boot_sector};
use crate::fs_ntfs::mft::apply_fixups;
use crate::fs_ntfs::runs::{self, DataRun};
use crate::part_resize::SliceIo;
use chrono::Utc;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_RUNS: usize = 65_536;
const MAX_ATTRS: usize = 512;
const MAX_BITMAP_BYTES: u64 = 512 << 20;
const MAX_INDEX_DEPTH: usize = 32;
const UPCASE_BYTES: u64 = 131_072;

const REC_MFT: u64 = 0;
const REC_MFTMIRR: u64 = 1;
const REC_LOGFILE: u64 = 2;
const REC_VOLUME: u64 = 3;
const REC_ROOT: u64 = 5;
const REC_BITMAP: u64 = 6;
const REC_UPCASE: u64 = 10;
/// First MFT record handed out to user files (records 16..23 stay reserved, as formatters do).
const FIRST_USER_REC: u64 = 24;

const AT_SI: u32 = 0x10;
const AT_ATTR_LIST: u32 = 0x20;
const AT_FILE_NAME: u32 = 0x30;
const AT_VOLUME_INFO: u32 = 0x70;
const AT_DATA: u32 = 0x80;
const AT_INDEX_ROOT: u32 = 0x90;
const AT_INDEX_ALLOC: u32 = 0xA0;
const AT_BITMAP: u32 = 0xB0;
const AT_REPARSE: u32 = 0xC0;
const AT_LOGGED_UTILITY: u32 = 0x100;
const AT_END: u32 = 0xFFFF_FFFF;

const REC_IN_USE: u16 = 0x0001;
const REC_IS_DIR: u16 = 0x0002;

const FA_ARCHIVE: u32 = 0x0000_0020;
const FA_REPARSE: u32 = 0x0000_0400;
const FA_ENCRYPTED: u32 = 0x0000_4000;
const FA_DIR_INDEX: u32 = 0x1000_0000;

const IE_SUBNODE: u16 = 0x0001;
const IE_LAST: u16 = 0x0002;
const NS_WIN32: u8 = 1;
const NS_DOS: u8 = 2;
const NS_WIN32_AND_DOS: u8 = 3;

const RESTART_VOLUME_IS_CLEAN: u16 = 0x0002;
const LOGFILE_NO_CLIENT: u16 = 0xFFFF;
const VOL_FLAG_DIRTY: u16 = 0x0001;
const FILETIME_UNIX_DIFF: u64 = 11_644_473_600;

fn inv(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

fn trunc() -> Error {
    inv("NTFS on-disk structure is truncated or out of bounds")
}

fn g16(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at.checked_add(2).ok_or_else(trunc)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or_else(trunc)
}

fn g32(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at.checked_add(4).ok_or_else(trunc)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(trunc)
}

fn g64(b: &[u8], at: usize) -> Result<u64> {
    b.get(at..at.checked_add(8).ok_or_else(trunc)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(trunc)
}

fn g8(b: &[u8], at: usize) -> Result<u8> {
    b.get(at).copied().ok_or_else(trunc)
}

fn put(b: &mut [u8], at: usize, v: &[u8]) -> Result<()> {
    let end = at.checked_add(v.len()).ok_or_else(trunc)?;
    b.get_mut(at..end).ok_or_else(trunc)?.copy_from_slice(v);
    Ok(())
}

fn p16(b: &mut [u8], at: usize, v: u16) -> Result<()> {
    put(b, at, &v.to_le_bytes())
}

fn p32(b: &mut [u8], at: usize, v: u32) -> Result<()> {
    put(b, at, &v.to_le_bytes())
}

fn p64(b: &mut [u8], at: usize, v: u64) -> Result<()> {
    put(b, at, &v.to_le_bytes())
}

fn sub(b: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    b.get(start..start.checked_add(len).ok_or_else(trunc)?)
        .ok_or_else(trunc)
}

fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

fn units_bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}

fn now_filetime() -> u64 {
    let now = Utc::now();
    let secs = u64::try_from(now.timestamp()).unwrap_or(0);
    secs.saturating_add(FILETIME_UNIX_DIFF)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(now.timestamp_subsec_nanos() / 100))
}

/// Remove the Update Sequence Array fixups from a `FILE`/`INDX`/`RSTR` buffer.
fn unseal(buf: &mut [u8], what: &str) -> Result<()> {
    apply_fixups(buf, 4, 6).map_err(|code| inv(format!("{what} failed USA fixup check ({code})")))
}

/// Re-apply Update Sequence Array fixups with an incremented sequence number.
fn seal(buf: &mut [u8]) -> Result<()> {
    let usa_off = usize::from(g16(buf, 4)?);
    let count = usize::from(g16(buf, 6)?);
    if count < 2 || count.saturating_sub(1).saturating_mul(512) > buf.len() {
        return Err(inv("invalid NTFS Update Sequence Array geometry"));
    }
    let mut usn = g16(buf, usa_off)?.wrapping_add(1);
    if usn == 0 || usn == 0xFFFF {
        usn = 1;
    }
    p16(buf, usa_off, usn)?;
    for i in 0..count - 1 {
        let tail = (i + 1) * 512 - 2;
        let saved = [g8(buf, tail)?, g8(buf, tail + 1)?];
        put(buf, usa_off + 2 + i * 2, &saved)?;
        p16(buf, tail, usn)?;
    }
    Ok(())
}

fn signed_min(v: i64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 {
        let top = raw[n - 1];
        let prev_neg = raw[n - 2] & 0x80 != 0;
        if (top == 0 && !prev_neg) || (top == 0xFF && prev_neg) {
            n -= 1;
        } else {
            break;
        }
    }
    raw[..n].to_vec()
}

/// Encode `(lcn, length)` extents as an NTFS mapping-pairs array (no sparse runs).
fn encode_runs(extents: &[(u64, u64)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut prev = 0i64;
    for &(lcn, len) in extents {
        let l = i64::try_from(len).map_err(|_| inv("NTFS run length overflow"))?;
        let c = i64::try_from(lcn).map_err(|_| inv("NTFS run LCN overflow"))?;
        let lb = signed_min(l);
        let ob = signed_min(c - prev);
        prev = c;
        out.push(((ob.len() as u8) << 4) | lb.len() as u8);
        out.extend_from_slice(&lb);
        out.extend_from_slice(&ob);
    }
    out.push(0);
    Ok(out)
}

fn attr_resident(ty: u32, name: &[u16], id: u16, indexed: bool, value: &[u8]) -> Vec<u8> {
    let nm = units_bytes(name);
    let name_off = 0x18usize;
    let val_off = (name_off + nm.len()).next_multiple_of(8);
    let total = (val_off + value.len()).next_multiple_of(8);
    let mut a = vec![0u8; total];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    a[9] = name.len() as u8;
    a[0x0A..0x0C].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[0x0E..0x10].copy_from_slice(&id.to_le_bytes());
    a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[0x14..0x16].copy_from_slice(&(val_off as u16).to_le_bytes());
    a[0x16] = u8::from(indexed);
    a[name_off..name_off + nm.len()].copy_from_slice(&nm);
    a[val_off..val_off + value.len()].copy_from_slice(value);
    a
}

fn attr_nonresident(
    ty: u32,
    name: &[u16],
    id: u16,
    extents: &[(u64, u64)],
    cluster: u64,
    data_size: u64,
) -> Result<Vec<u8>> {
    let nm = units_bytes(name);
    let clusters: u64 = extents.iter().map(|e| e.1).sum();
    let name_off = 0x40usize;
    let run_off = (name_off + nm.len()).next_multiple_of(8);
    let rb = encode_runs(extents)?;
    let total = (run_off + rb.len()).next_multiple_of(8);
    let mut a = vec![0u8; total];
    p32(&mut a, 0, ty)?;
    p32(&mut a, 4, total as u32)?;
    a[8] = 1;
    a[9] = name.len() as u8;
    p16(&mut a, 0x0A, name_off as u16)?;
    p16(&mut a, 0x0E, id)?;
    p64(&mut a, 0x10, 0)?;
    p64(&mut a, 0x18, clusters.saturating_sub(1))?;
    p16(&mut a, 0x20, run_off as u16)?;
    p64(&mut a, 0x28, clusters.saturating_mul(cluster))?;
    p64(&mut a, 0x30, data_size)?;
    p64(&mut a, 0x38, data_size)?;
    put(&mut a, name_off, &nm)?;
    put(&mut a, run_off, &rb)?;
    Ok(a)
}

#[derive(Clone, Debug)]
struct Attr {
    off: usize,
    len: usize,
    ty: u32,
    nonres: bool,
    name: Vec<u16>,
}

fn parse_attrs(rec: &[u8]) -> Result<Vec<Attr>> {
    let first = usize::from(g16(rec, 0x14)?);
    let used = (g32(rec, 0x18)? as usize).min(rec.len());
    let mut pos = first;
    let mut out = Vec::new();
    loop {
        let ty = g32(rec, pos)?;
        if ty == AT_END {
            break;
        }
        let len = g32(rec, pos + 4)? as usize;
        if len < 0x18 || !len.is_multiple_of(8) || pos.saturating_add(len) > used {
            return Err(inv("NTFS MFT record contains a malformed attribute header"));
        }
        let nonres = g8(rec, pos + 8)? != 0;
        let name_len = usize::from(g8(rec, pos + 9)?);
        let name_off = usize::from(g16(rec, pos + 0x0A)?);
        let name = if name_len == 0 {
            Vec::new()
        } else {
            if name_off + name_len * 2 > len {
                return Err(inv("NTFS attribute name exceeds attribute length"));
            }
            utf16_units(sub(rec, pos + name_off, name_len * 2)?)
        };
        out.push(Attr {
            off: pos,
            len,
            ty,
            nonres,
            name,
        });
        if out.len() > MAX_ATTRS {
            return Err(inv("NTFS MFT record has too many attributes"));
        }
        pos += len;
    }
    Ok(out)
}

fn attr_bytes<'a>(rec: &'a [u8], a: &Attr) -> Result<&'a [u8]> {
    sub(rec, a.off, a.len)
}

fn res_value<'a>(rec: &'a [u8], a: &Attr) -> Result<&'a [u8]> {
    if a.nonres {
        return Err(inv("expected a resident NTFS attribute"));
    }
    let vlen = g32(rec, a.off + 0x10)? as usize;
    let voff = usize::from(g16(rec, a.off + 0x14)?);
    if voff.saturating_add(vlen) > a.len {
        return Err(inv("NTFS resident value exceeds attribute length"));
    }
    sub(rec, a.off + voff, vlen)
}

struct NrInfo {
    runs: Vec<DataRun>,
    data_size: u64,
    init_size: u64,
}

fn nr_info(rec: &[u8], a: &Attr) -> Result<NrInfo> {
    if !a.nonres {
        return Err(inv("expected a non-resident NTFS attribute"));
    }
    let lowest = g64(rec, a.off + 0x10)?;
    let run_off = usize::from(g16(rec, a.off + 0x20)?);
    if run_off >= a.len {
        return Err(inv("NTFS runlist offset exceeds attribute length"));
    }
    let rl = sub(rec, a.off + run_off, a.len - run_off)?;
    let runs = runs::decode(rl, lowest, MAX_RUNS)?;
    Ok(NrInfo {
        runs,
        data_size: g64(rec, a.off + 0x30)?,
        init_size: g64(rec, a.off + 0x38)?,
    })
}

fn find<'a>(attrs: &'a [Attr], ty: u32, name: &[u16]) -> Option<&'a Attr> {
    attrs.iter().find(|a| a.ty == ty && a.name == name)
}

fn i30() -> Vec<u16> {
    "$I30".encode_utf16().collect()
}

/// Map `[offset, offset+len)` of a runlist-backed stream to absolute slice byte ranges.
fn map_stream(
    runs: &[DataRun],
    cluster: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<(Option<u64>, u64, u64)>> {
    let mut out = Vec::new();
    let mut pos = offset;
    let end = offset.checked_add(len).ok_or_else(trunc)?;
    while pos < end {
        let vcn = pos / cluster;
        let run = runs
            .iter()
            .find(|r| vcn >= r.vcn && vcn < r.vcn.saturating_add(r.length))
            .ok_or_else(|| inv("NTFS stream offset is not mapped by its runlist"))?;
        let run_end = run
            .vcn
            .checked_add(run.length)
            .and_then(|v| v.checked_mul(cluster))
            .ok_or_else(trunc)?;
        let take = (end - pos).min(run_end - pos);
        let abs = match run.lcn {
            Some(lcn) => Some(
                lcn.checked_add(vcn - run.vcn)
                    .and_then(|c| c.checked_mul(cluster))
                    .and_then(|b| b.checked_add(pos % cluster))
                    .ok_or_else(trunc)?,
            ),
            None => None,
        };
        out.push((abs, pos - offset, take));
        pos += take;
    }
    Ok(out)
}

fn read_stream(
    io: &mut SliceIo,
    runs: &[DataRun],
    cluster: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>> {
    let n = usize::try_from(len).map_err(|_| trunc())?;
    let mut out = vec![0u8; n];
    for (abs, rel, take) in map_stream(runs, cluster, offset, len)? {
        if let Some(a) = abs {
            let r = rel as usize;
            let t = take as usize;
            io.read_at(a, out.get_mut(r..r + t).ok_or_else(trunc)?)?;
        }
    }
    Ok(out)
}

fn stream_writes(
    runs: &[DataRun],
    cluster: u64,
    offset: u64,
    data: &[u8],
    out: &mut Vec<(u64, Vec<u8>)>,
) -> Result<()> {
    for (abs, rel, take) in map_stream(runs, cluster, offset, data.len() as u64)? {
        let a = abs.ok_or_else(|| inv("refusing to write into a sparse NTFS run"))?;
        let r = rel as usize;
        out.push((a, sub(data, r, take as usize)?.to_vec()));
    }
    Ok(())
}

/// Validate a leaf name for the Win32 namespace and return its UTF-16 code units.
fn validate_name(name: &str) -> Result<Vec<u16>> {
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.is_empty() || units.len() > 255 {
        return Err(Error::Usage(format!(
            "NTFS file name '{name}' must be 1..255 UTF-16 code units"
        )));
    }
    if name
        .chars()
        .any(|c| (c as u32) < 0x20 || "\"*/:<>?\\|".contains(c))
    {
        return Err(Error::Usage(format!(
            "NTFS file name '{name}' contains a character that is not allowed in the Win32 namespace"
        )));
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(Error::Usage(format!(
            "NTFS file name '{name}' must not end with a space or a dot"
        )));
    }
    Ok(units)
}

/// True when `name` is already a valid upper-case 8.3 DOS name (stored as WIN32_AND_DOS).
fn is_dos_name(name: &str) -> bool {
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) => (b, Some(e)),
        None => (name, None),
    };
    let ok = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || "!#$%&'()-@^_`{}~".contains(c))
    };
    (1..=8).contains(&base.len())
        && ok(base)
        && ext.is_none_or(|e| (1..=3).contains(&e.len()) && ok(e))
}

#[derive(Clone)]
struct Entry {
    raw: Vec<u8>,
}

impl Entry {
    fn flags(&self) -> u16 {
        g16(&self.raw, 0x0C).unwrap_or(IE_LAST)
    }
    fn is_last(&self) -> bool {
        self.flags() & IE_LAST != 0
    }
    fn sub_vcn(&self) -> Option<u64> {
        if self.flags() & IE_SUBNODE == 0 {
            return None;
        }
        g64(&self.raw, self.raw.len().checked_sub(8)?).ok()
    }
    fn mref(&self) -> u64 {
        g64(&self.raw, 0).unwrap_or(0)
    }
    fn key(&self) -> Result<&[u8]> {
        let klen = usize::from(g16(&self.raw, 0x0A)?);
        sub(&self.raw, 0x10, klen)
    }
    fn name(&self) -> Result<Vec<u16>> {
        let k = self.key()?;
        let n = usize::from(g8(k, 0x40)?);
        Ok(utf16_units(sub(k, 0x42, n * 2)?))
    }
    fn namespace(&self) -> u8 {
        self.key()
            .ok()
            .and_then(|k| k.get(0x41).copied())
            .unwrap_or(0)
    }
    fn new(rec: u64, seq: u16, key: &[u8]) -> Self {
        let len = (0x10 + key.len()).next_multiple_of(8);
        let mut raw = vec![0u8; len];
        let r = (rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(seq) << 48);
        raw[0..8].copy_from_slice(&r.to_le_bytes());
        raw[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        raw[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
        raw[0x10..0x10 + key.len()].copy_from_slice(key);
        Self { raw }
    }
    /// Return a copy of this (leaf) entry that points at child node `vcn`.
    fn with_subnode(&self, vcn: u64) -> Result<Self> {
        let base_len = if self.flags() & IE_SUBNODE != 0 {
            self.raw.len().saturating_sub(8)
        } else {
            self.raw.len()
        };
        let mut raw = sub(&self.raw, 0, base_len)?.to_vec();
        raw.extend_from_slice(&vcn.to_le_bytes());
        let len = raw.len() as u16;
        p16(&mut raw, 0x08, len)?;
        let f = g16(&raw, 0x0C)? | IE_SUBNODE;
        p16(&mut raw, 0x0C, f)?;
        Ok(Self { raw })
    }
    /// Return a copy of this entry with its trailing child subnode VCN removed.
    fn without_subnode(&self) -> Result<Self> {
        if self.flags() & IE_SUBNODE == 0 {
            return Ok(self.clone());
        }
        let base_len = self.raw.len().checked_sub(8).ok_or_else(trunc)?;
        if base_len < 0x10 || !base_len.is_multiple_of(8) {
            return Err(inv("NTFS index entry has an invalid base length"));
        }
        let mut raw = sub(&self.raw, 0, base_len)?.to_vec();
        p16(&mut raw, 0x08, base_len as u16)?;
        let f = g16(&raw, 0x0C)? & !IE_SUBNODE;
        p16(&mut raw, 0x0C, f)?;
        Ok(Self { raw })
    }
}

fn parse_entries(area: &[u8]) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let len = usize::from(g16(area, pos + 0x08)?);
        let flags = g16(area, pos + 0x0C)?;
        if len < 0x10 || len % 8 != 0 || pos + len > area.len() {
            return Err(inv("NTFS index entry has an invalid length"));
        }
        let e = Entry {
            raw: sub(area, pos, len)?.to_vec(),
        };
        if flags & IE_LAST == 0 {
            let klen = usize::from(g16(area, pos + 0x0A)?);
            if klen < 0x42 || 0x10 + klen > len {
                return Err(inv("NTFS $I30 index entry key is malformed"));
            }
        }
        out.push(e);
        pos += len;
        if flags & IE_LAST != 0 {
            break;
        }
        if out.len() > 65_536 {
            return Err(inv("NTFS index node has too many entries"));
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NodeId {
    Root,
    Block(u64),
}

struct IndxBlock {
    prefix: Vec<u8>,
    entries: Vec<Entry>,
    capacity: usize,
    dirty: bool,
}

/// In-memory editable view of one directory's `$I30` index.
struct DirIndex {
    dir: u64,
    ir_id: u16,
    root_hdr: Vec<u8>,
    root_entries: Vec<Entry>,
    root_large: bool,
    root_dirty: bool,
    block_size: usize,
    vcn_unit: u64,
    vcn_step: u64,
    ia_runs: Vec<DataRun>,
    ia_alloc_bytes: u64,
    ia_data_size: u64,
    ia_id: Option<u16>,
    ia_dirty: bool,
    bm: Vec<u8>,
    bm_runs: Option<Vec<DataRun>>,
    bm_alloc_bytes: u64,
    bm_id: Option<u16>,
    bm_dirty: bool,
    blocks: BTreeMap<u64, IndxBlock>,
    freed_vcns: BTreeSet<u64>,
    zero_writes: Vec<(u64, Vec<u8>)>,
    expanded: bool,
}

type BuiltData = (Vec<u8>, u64, Vec<(u64, u64)>);

enum Loc {
    Found(NodeId, usize),
    Insert(NodeId, usize),
}

fn runs_to_extents(runs_list: &[DataRun]) -> Result<Vec<(u64, u64)>> {
    runs_to_nonsparse_extents(
        runs_list,
        "NTFS_MFT_FULL: sparse $MFT stream cannot be grown safely",
    )
}

fn runs_to_nonsparse_extents(runs_list: &[DataRun], err_msg: &str) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::with_capacity(runs_list.len());
    for r in runs_list {
        let lcn = r.lcn.ok_or_else(|| inv(err_msg))?;
        out.push((lcn, r.length));
    }
    Ok(out)
}

fn end_entry(sub_vcn: Option<u64>) -> Result<Entry> {
    let mut end = Entry { raw: vec![0u8; 16] };
    p16(&mut end.raw, 0x08, 16)?;
    p16(&mut end.raw, 0x0C, IE_LAST)?;
    match sub_vcn {
        Some(v) => end.with_subnode(v),
        None => Ok(end),
    }
}

fn make_indx_prefix(block_size: usize, vcn: u64, is_internal: bool) -> Result<(Vec<u8>, usize)> {
    let usa_count = block_size / 512 + 1;
    let first = (0x28 + usa_count * 2).next_multiple_of(8);
    if first >= block_size {
        return Err(inv("INDX block size is too small for its header"));
    }
    let eoff = first - 0x18;
    let mut prefix = vec![0u8; first];
    put(&mut prefix, 0, b"INDX")?;
    p16(&mut prefix, 4, 0x28)?;
    p16(&mut prefix, 6, usa_count as u16)?;
    p64(&mut prefix, 0x10, vcn)?;
    p32(&mut prefix, 0x18, eoff as u32)?;
    p32(&mut prefix, 0x20, (block_size - 0x18) as u32)?;
    prefix[0x24] = u8::from(is_internal);
    let capacity = block_size - 0x18 - eoff;
    Ok((prefix, capacity))
}

/// Choose a split index `s` in `1..real_count - 1` so both halves have at least one real entry
/// and fit within `capacity`. When `prefer_short` is true, picks the smallest promoted entry to
/// keep `$INDEX_ROOT` as compact as possible; otherwise minimizes size imbalance.
fn pick_split_index(
    entries: &[Entry],
    is_internal: bool,
    capacity: usize,
    prefer_short: bool,
) -> Result<usize> {
    let real_count = entries.len().checked_sub(1).ok_or_else(trunc)?;
    if real_count < 3 {
        return Err(inv(
            "NTFS_INDEX_SPLIT_UNSUPPORTED: index node has too few entries to split cleanly (0 bytes written)",
        ));
    }
    let end_size = if is_internal { 24usize } else { 16usize };
    let total: usize = entries.iter().map(|e| e.raw.len()).sum();
    let mut prefix_sum = entries[0].raw.len();
    let mut best: Option<((usize, usize), usize)> = None;
    for (s, mid) in entries.iter().enumerate().take(real_count - 1).skip(1) {
        let left_bytes = prefix_sum + end_size;
        let right_bytes = total - prefix_sum - mid.raw.len();
        prefix_sum += mid.raw.len();
        if left_bytes > capacity || right_bytes > capacity {
            continue;
        }
        let diff = left_bytes.abs_diff(right_bytes);
        let key = if prefer_short {
            (mid.raw.len(), diff)
        } else {
            (diff, mid.raw.len())
        };
        if best.is_none_or(|(bk, _)| key < bk) {
            best = Some((key, s));
        }
    }
    best.map(|(_, s)| s).ok_or_else(|| {
        inv(
            "NTFS_INDEX_SPLIT_UNSUPPORTED: index node entries cannot be split to fit block capacity (0 bytes written)",
        )
    })
}

fn append_runs(runs_list: &mut Vec<DataRun>, extents: &[(u64, u64)]) -> Result<()> {
    let mut next_vcn = runs_list
        .last()
        .map_or(0, |r| r.vcn.saturating_add(r.length));
    for &(lcn, len) in extents {
        if len == 0 {
            continue;
        }
        if let Some(last) = runs_list.last_mut()
            && let Some(prev) = last.lcn
            && prev.checked_add(last.length) == Some(lcn)
        {
            last.length = last
                .length
                .checked_add(len)
                .ok_or_else(|| inv("NTFS run length overflow"))?;
        } else {
            runs_list.push(DataRun {
                vcn: next_vcn,
                lcn: Some(lcn),
                length: len,
            });
        }
        next_vcn = next_vcn
            .checked_add(len)
            .ok_or_else(|| inv("NTFS VCN overflow"))?;
    }
    Ok(())
}

/// Mutable state for one NTFS write transaction (nothing reaches disk until `flush`).
struct Ntfs {
    geom: BootGeometry,
    rec_size: usize,
    cluster: u64,
    mft_runs: Vec<DataRun>,
    mft_alloc_bytes: u64,
    mft_data_bytes: u64,
    mft_init_bytes: u64,
    mft_records: u64,
    initial_mft_records: u64,
    mirr_runs: Vec<DataRun>,
    mirr_records: u64,
    mftbm: Vec<u8>,
    mftbm_runs: Option<Vec<DataRun>>,
    mftbm_alloc_bytes: u64,
    mftbm_dirty: bool,
    lcnbm: Vec<u8>,
    lcnbm_runs: Vec<DataRun>,
    lcnbm_dirty: BTreeSet<u64>,
    upcase: Vec<u16>,
    records: BTreeMap<u64, Vec<u8>>,
    dirty_recs: BTreeSet<u64>,
    mft_zero_writes: Vec<(u64, Vec<u8>)>,
    data_writes: Vec<(u64, Vec<u8>)>,
    allocated: u64,
    freed: u64,
    warnings: Vec<String>,
}

impl Ntfs {
    fn load(io: &mut SliceIo, slice_len: u64) -> Result<Self> {
        let head = io.read_vec(0, 512.min(slice_len as usize))?;
        if is_bitlocker(&head) {
            return Err(inv(
                "BITLOCKER_ENCRYPTED: volume is BitLocker-encrypted (-FVE-FS-); mount-free writes are refused",
            ));
        }
        let geom = parse_boot_sector(&head).ok_or_else(|| inv("invalid NTFS boot sector"))?;
        let vol_bytes = geom
            .total_sectors
            .checked_mul(u64::from(geom.bytes_per_sector))
            .ok_or_else(trunc)?;
        if vol_bytes > slice_len {
            return Err(inv(format!(
                "NTFS volume claims {vol_bytes} bytes exceeding slice {slice_len}"
            )));
        }
        let rec_size = geom.mft_record_size as usize;
        if rec_size < 1024 || !rec_size.is_multiple_of(512) {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: NTFS MFT record size {rec_size} is not supported for writing"
            )));
        }
        let cluster = u64::from(geom.cluster_bytes);
        let rec0_off = geom.cluster_offset(geom.mft_lcn).ok_or_else(trunc)?;
        let mut rec0 = io.read_vec(rec0_off, rec_size)?;
        if rec0.get(0..4) != Some(b"FILE".as_slice()) {
            return Err(inv("NTFS $MFT record 0 has no FILE signature"));
        }
        unseal(&mut rec0, "$MFT record 0")?;
        let attrs = parse_attrs(&rec0)?;
        if find(&attrs, AT_ATTR_LIST, &[]).is_some() {
            return Err(inv(
                "UNSUPPORTED_FEATURE: $MFT uses an $ATTRIBUTE_LIST (extension records); mount-free writes are refused",
            ));
        }
        let data = find(&attrs, AT_DATA, &[])
            .filter(|a| a.nonres)
            .ok_or_else(|| inv("$MFT record 0 lacks a non-resident $DATA attribute"))?;
        let mft = nr_info(&rec0, data)?;
        let mft_alloc_bytes = mft
            .runs
            .iter()
            .try_fold(0u64, |acc, r| acc.checked_add(r.length))
            .and_then(|c| c.checked_mul(cluster))
            .ok_or_else(trunc)?;
        let mft_bytes = mft.data_size.min(mft.init_size);
        let bm_attr =
            find(&attrs, AT_BITMAP, &[]).ok_or_else(|| inv("$MFT record 0 lacks $BITMAP"))?;
        let (mftbm, mftbm_runs, mftbm_alloc_bytes) = if bm_attr.nonres {
            let info = nr_info(&rec0, bm_attr)?;
            if info.data_size > MAX_BITMAP_BYTES {
                return Err(inv("$MFT:$BITMAP is too large"));
            }
            let bm_alloc = info
                .runs
                .iter()
                .try_fold(0u64, |acc, r| acc.checked_add(r.length))
                .and_then(|c| c.checked_mul(cluster))
                .ok_or_else(trunc)?;
            (
                read_stream(io, &info.runs, cluster, 0, info.data_size)?,
                Some(info.runs),
                bm_alloc,
            )
        } else {
            (res_value(&rec0, bm_attr)?.to_vec(), None, 0)
        };
        let mft_records = (mft_bytes / rec_size as u64).min(mftbm.len() as u64 * 8);
        let mut me = Self {
            geom,
            rec_size,
            cluster,
            mft_runs: mft.runs,
            mft_alloc_bytes,
            mft_data_bytes: mft.data_size,
            mft_init_bytes: mft.init_size,
            mft_records,
            initial_mft_records: mft_records,
            mirr_runs: Vec::new(),
            mirr_records: 0,
            mftbm,
            mftbm_runs,
            mftbm_alloc_bytes,
            mftbm_dirty: false,
            lcnbm: Vec::new(),
            lcnbm_runs: Vec::new(),
            lcnbm_dirty: BTreeSet::new(),
            upcase: Vec::new(),
            records: BTreeMap::new(),
            dirty_recs: BTreeSet::new(),
            mft_zero_writes: Vec::new(),
            data_writes: Vec::new(),
            allocated: 0,
            freed: 0,
            warnings: Vec::new(),
        };
        me.records.insert(REC_MFT, rec0);

        // $MFTMirr geometry.
        let mirr = me.load_rec(io, REC_MFTMIRR)?;
        let mattrs = parse_attrs(&mirr)?;
        let mdata = find(&mattrs, AT_DATA, &[])
            .filter(|a| a.nonres)
            .ok_or_else(|| inv("$MFTMirr lacks a non-resident $DATA attribute"))?;
        let minfo = nr_info(&mirr, mdata)?;
        me.mirr_records = minfo.data_size / rec_size as u64;
        me.mirr_runs = minfo.runs;

        me.check_volume(io)?;
        me.check_logfile(io)?;

        // $Bitmap.
        let bm = me.load_rec(io, REC_BITMAP)?;
        let battrs = parse_attrs(&bm)?;
        let bdata = find(&battrs, AT_DATA, &[])
            .filter(|a| a.nonres)
            .ok_or_else(|| inv("$Bitmap lacks a non-resident $DATA attribute"))?;
        let binfo = nr_info(&bm, bdata)?;
        if binfo.data_size > MAX_BITMAP_BYTES
            || binfo.data_size.saturating_mul(8) < me.geom.total_clusters
        {
            return Err(inv("$Bitmap size does not cover the volume"));
        }
        me.lcnbm = read_stream(io, &binfo.runs, cluster, 0, binfo.data_size)?;
        me.lcnbm_runs = binfo.runs;

        // $UpCase.
        let up = me.load_rec(io, REC_UPCASE)?;
        let uattrs = parse_attrs(&up)?;
        let udata = find(&uattrs, AT_DATA, &[])
            .filter(|a| a.nonres)
            .ok_or_else(|| inv("UNSUPPORTED_FEATURE: NTFS $UpCase table is missing"))?;
        let uinfo = nr_info(&up, udata)?;
        if uinfo.data_size != UPCASE_BYTES {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: NTFS $UpCase table has unexpected size {}",
                uinfo.data_size
            )));
        }
        me.upcase = utf16_units(&read_stream(io, &uinfo.runs, cluster, 0, UPCASE_BYTES)?);
        Ok(me)
    }

    fn check_volume(&mut self, io: &mut SliceIo) -> Result<()> {
        let vol = self.load_rec(io, REC_VOLUME)?;
        let attrs = parse_attrs(&vol)?;
        let vi = find(&attrs, AT_VOLUME_INFO, &[])
            .ok_or_else(|| inv("$Volume lacks $VOLUME_INFORMATION"))?;
        let v = res_value(&vol, vi)?;
        let major = g8(v, 8)?;
        let flags = g16(v, 10)?;
        if flags & VOL_FLAG_DIRTY != 0 {
            return Err(inv(
                "DIRTY_FILESYSTEM: NTFS $Volume dirty flag is set; run Windows chkdsk first",
            ));
        }
        if major < 3 {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: NTFS version {major}.x volumes are not supported for writing (3.x required)"
            )));
        }
        Ok(())
    }

    /// Refuse unless `$LogFile` is empty (all 0xFF) or its current restart area is clean.
    fn check_logfile(&mut self, io: &mut SliceIo) -> Result<()> {
        let rec = self.load_rec(io, REC_LOGFILE)?;
        let attrs = parse_attrs(&rec)?;
        let data = find(&attrs, AT_DATA, &[])
            .filter(|a| a.nonres)
            .ok_or_else(|| inv("$LogFile lacks a non-resident $DATA attribute"))?;
        let info = nr_info(&rec, data)?;
        if info.data_size < 8192 {
            return Err(inv(
                "DIRTY_FILESYSTEM: NTFS $LogFile is too small to verify",
            ));
        }
        let head = read_stream(io, &info.runs, self.cluster, 0, 4096)?;
        if head.iter().all(|&b| b == 0xFF) {
            return Ok(());
        }
        let mut best: Option<(u64, bool)> = None;
        let mut page_off = 0u64;
        for _ in 0..2 {
            let probe = read_stream(io, &info.runs, self.cluster, page_off, 512)?;
            if probe.get(0..4) != Some(b"RSTR".as_slice()) {
                break;
            }
            let page_size = u64::from(g32(&probe, 0x10)?);
            if !page_size.is_power_of_two()
                || !(512..=65_536).contains(&page_size)
                || page_off + page_size > info.data_size
            {
                break;
            }
            let mut page = read_stream(io, &info.runs, self.cluster, page_off, page_size)?;
            if unseal(&mut page, "$LogFile restart page").is_err() {
                break;
            }
            let ra = usize::from(g16(&page, 0x18)?);
            let lsn = g64(&page, ra)?;
            let in_use = g16(&page, ra + 0x0C)?;
            let flags = g16(&page, ra + 0x0E)?;
            let clean = flags & RESTART_VOLUME_IS_CLEAN != 0 || in_use == LOGFILE_NO_CLIENT;
            if best.is_none_or(|(b, _)| lsn >= b) {
                best = Some((lsn, clean));
            }
            page_off += page_size;
        }
        match best {
            Some((_, true)) => Ok(()),
            Some((_, false)) => Err(inv(
                "DIRTY_FILESYSTEM: NTFS $LogFile restart area is not clean (unreplayed transactions); boot Windows or run chkdsk first",
            )),
            None => Err(inv(
                "DIRTY_FILESYSTEM: NTFS $LogFile has no valid restart page and is not empty",
            )),
        }
    }

    fn up(&self, u: u16) -> u16 {
        self.upcase.get(usize::from(u)).copied().unwrap_or(u)
    }

    /// `$FILE_NAME` collation: upper-cased code units first, then exact code units.
    fn collate(&self, a: &[u16], b: &[u16]) -> Ordering {
        let ci = a
            .iter()
            .map(|&u| self.up(u))
            .cmp(b.iter().map(|&u| self.up(u)));
        ci.then_with(|| a.cmp(b))
    }

    fn names_eq(&self, a: &[u16], b: &[u16]) -> bool {
        a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| self.up(x) == self.up(y))
    }

    fn rec_offset(&self, n: u64) -> u64 {
        n.saturating_mul(self.rec_size as u64)
    }

    fn read_raw_rec(&self, io: &mut SliceIo, n: u64) -> Result<Vec<u8>> {
        if n >= self.mft_records {
            return Err(inv(format!(
                "MFT record {n} is beyond the initialized $MFT"
            )));
        }
        read_stream(
            io,
            &self.mft_runs,
            self.cluster,
            self.rec_offset(n),
            self.rec_size as u64,
        )
    }

    fn load_rec(&mut self, io: &mut SliceIo, n: u64) -> Result<Vec<u8>> {
        if let Some(r) = self.records.get(&n) {
            return Ok(r.clone());
        }
        let mut raw = self.read_raw_rec(io, n)?;
        if raw.get(0..4) != Some(b"FILE".as_slice()) {
            return Err(inv(format!("MFT record {n} has no FILE signature")));
        }
        unseal(&mut raw, &format!("MFT record {n}"))?;
        self.records.insert(n, raw.clone());
        Ok(raw)
    }

    fn store_rec(&mut self, n: u64, rec: Vec<u8>) {
        self.records.insert(n, rec);
        self.dirty_recs.insert(n);
    }

    /// Load a live record by MFT reference, checking the sequence number and in-use flag.
    fn load_ref(&mut self, io: &mut SliceIo, mref: u64) -> Result<(u64, Vec<u8>)> {
        let n = mref & 0x0000_FFFF_FFFF_FFFF;
        let seq = (mref >> 48) as u16;
        let rec = self.load_rec(io, n)?;
        if g16(&rec, 0x16)? & REC_IN_USE == 0 {
            return Err(inv(format!("index references free MFT record {n}")));
        }
        if seq != 0 && g16(&rec, 0x10)? != seq {
            return Err(inv(format!(
                "index reference to MFT record {n} has a stale sequence number"
            )));
        }
        if g64(&rec, 0x20)? != 0 {
            return Err(inv(format!("MFT record {n} is an extension record")));
        }
        Ok((n, rec))
    }

    fn lcn_used(&self, lcn: u64) -> bool {
        self.lcnbm
            .get((lcn / 8) as usize)
            .is_none_or(|b| b & (1 << (lcn % 8)) != 0)
    }

    fn lcn_set(&mut self, lcn: u64, used: bool) -> Result<()> {
        let idx = (lcn / 8) as usize;
        let b = self.lcnbm.get_mut(idx).ok_or_else(trunc)?;
        if used {
            *b |= 1 << (lcn % 8);
        } else {
            *b &= !(1 << (lcn % 8));
        }
        self.lcnbm_dirty.insert(idx as u64 / self.cluster);
        Ok(())
    }

    /// Allocate `n` clusters: one contiguous run if possible, otherwise first-fit fragments.
    fn alloc_clusters(&mut self, n: u64) -> Result<Vec<(u64, u64)>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let total = self.geom.total_clusters;
        let mut free_runs: Vec<(u64, u64)> = Vec::new();
        let mut lcn = 0u64;
        while lcn < total {
            if lcn.is_multiple_of(8) && self.lcnbm.get((lcn / 8) as usize) == Some(&0xFF) {
                lcn += 8;
                continue;
            }
            if self.lcn_used(lcn) {
                lcn += 1;
                continue;
            }
            let start = lcn;
            while lcn < total && !self.lcn_used(lcn) {
                if lcn.is_multiple_of(8)
                    && lcn + 8 <= total
                    && self.lcnbm.get((lcn / 8) as usize) == Some(&0)
                {
                    lcn += 8;
                } else {
                    lcn += 1;
                }
            }
            free_runs.push((start, lcn - start));
        }
        let free: u64 = free_runs.iter().map(|r| r.1).sum();
        if free < n {
            return Err(inv(format!(
                "INSUFFICIENT_SPACE: need {n} free NTFS cluster(s), only {free} available"
            )));
        }
        let picked = if let Some(&(s, _)) = free_runs.iter().find(|r| r.1 >= n) {
            vec![(s, n)]
        } else {
            let mut left = n;
            let mut v = Vec::new();
            for &(s, l) in &free_runs {
                if left == 0 {
                    break;
                }
                let take = l.min(left);
                v.push((s, take));
                left -= take;
            }
            v
        };
        for &(s, l) in &picked {
            for c in s..s + l {
                self.lcn_set(c, true)?;
            }
        }
        self.allocated = self.allocated.saturating_add(n);
        Ok(picked)
    }

    fn free_runs(&mut self, runs_list: &[DataRun]) -> Result<()> {
        for r in runs_list {
            if let Some(l) = r.lcn {
                if l.saturating_add(r.length) > self.geom.total_clusters {
                    return Err(inv("NTFS runlist points past the end of the volume"));
                }
                for c in l..l + r.length {
                    self.lcn_set(c, false)?;
                }
                self.freed = self.freed.saturating_add(r.length);
            }
        }
        Ok(())
    }

    fn mftbm_get(&self, n: u64) -> bool {
        self.mftbm
            .get((n / 8) as usize)
            .is_some_and(|b| b & (1 << (n % 8)) != 0)
    }

    fn mftbm_set(&mut self, n: u64, used: bool) -> Result<()> {
        let b = self.mftbm.get_mut((n / 8) as usize).ok_or_else(trunc)?;
        if used {
            *b |= 1 << (n % 8);
        } else {
            *b &= !(1 << (n % 8));
        }
        self.mftbm_dirty = true;
        Ok(())
    }

    /// Prefer allocating `n` contiguous clusters immediately after `last_lcn + last_len`.
    fn alloc_preferred_after(&mut self, runs_list: &[DataRun], n: u64) -> Result<Vec<(u64, u64)>> {
        if let Some(last) = runs_list.last()
            && let Some(prev) = last.lcn
            && let Some(start) = prev.checked_add(last.length)
            && let Some(end) = start.checked_add(n)
            && end <= self.geom.total_clusters
            && (start..end).all(|c| !self.lcn_used(c))
        {
            for c in start..end {
                self.lcn_set(c, true)?;
            }
            self.allocated = self.allocated.saturating_add(n);
            return Ok(vec![(start, n)]);
        }
        self.alloc_clusters(n)
    }

    /// Grow `$MFT` (and `$MFT:$BITMAP` if needed) when all initialized user records are in use.
    fn grow_mft(&mut self) -> Result<()> {
        let rs = self.rec_size as u64;
        if self.mft_data_bytes != self.mft_init_bytes
            || !self.mft_data_bytes.is_multiple_of(rs)
            || self.mft_data_bytes > self.mft_alloc_bytes
        {
            return Err(inv(
                "NTFS_MFT_FULL: $MFT has an unsupported partially initialized layout",
            ));
        }
        let rec0_snap = self
            .records
            .get(&REC_MFT)
            .cloned()
            .ok_or_else(|| inv("NTFS_MFT_FULL: $MFT record 0 is not loaded"))?;
        let mft_runs_snap = self.mft_runs.clone();
        let mft_alloc_snap = self.mft_alloc_bytes;
        let mft_data_snap = self.mft_data_bytes;
        let mft_init_snap = self.mft_init_bytes;
        let mft_records_snap = self.mft_records;
        let mftbm_snap = self.mftbm.clone();
        let mftbm_runs_snap = self.mftbm_runs.clone();
        let mftbm_alloc_snap = self.mftbm_alloc_bytes;
        let mftbm_dirty_snap = self.mftbm_dirty;
        let lcnbm_snap = self.lcnbm.clone();
        let lcnbm_dirty_snap = self.lcnbm_dirty.clone();
        let allocated_snap = self.allocated;
        let zero_writes_len = self.mft_zero_writes.len();

        let rollback = |me: &mut Self| {
            me.mft_runs = mft_runs_snap;
            me.mft_alloc_bytes = mft_alloc_snap;
            me.mft_data_bytes = mft_data_snap;
            me.mft_init_bytes = mft_init_snap;
            me.mft_records = mft_records_snap;
            me.mftbm = mftbm_snap;
            me.mftbm_runs = mftbm_runs_snap;
            me.mftbm_alloc_bytes = mftbm_alloc_snap;
            me.mftbm_dirty = mftbm_dirty_snap;
            me.lcnbm = lcnbm_snap;
            me.lcnbm_dirty = lcnbm_dirty_snap;
            me.allocated = allocated_snap;
            me.mft_zero_writes.truncate(zero_writes_len);
        };

        let old_bytes = self.mft_data_bytes;
        let mut new_bytes = self.mft_alloc_bytes;
        let cur_rec_cap = old_bytes / rs;
        let bm_rec_cap = (self.mftbm.len() as u64).saturating_mul(8);
        if self.mft_records < cur_rec_cap && self.mft_records < bm_rec_cap {
            // Unexpected truncation by bitmap; extend bitmap below without growing $MFT:$DATA.
            new_bytes = old_bytes;
        } else if new_bytes.saturating_sub(old_bytes) < rs {
            // Need new cluster(s) for $MFT:$DATA (grow by 4 clusters when free, else 1).
            let mft_ext_check = runs_to_extents(&self.mft_runs);
            if let Err(e) = mft_ext_check {
                rollback(self);
                return Err(e);
            }
            let added = self
                .alloc_preferred_after(&self.mft_runs.clone(), 4)
                .or_else(|_| self.alloc_preferred_after(&self.mft_runs.clone(), 1));
            let extents = match added {
                Ok(ext) => ext,
                Err(_) => {
                    rollback(self);
                    return Err(inv(format!(
                        "NTFS_MFT_FULL: all {} initialized $MFT records are in use and no free clusters remain to grow $MFT",
                        self.mft_records
                    )));
                }
            };
            if let Err(e) = append_runs(&mut self.mft_runs, &extents) {
                rollback(self);
                return Err(e);
            }
            let Some(new_alloc) = self
                .mft_runs
                .iter()
                .try_fold(0u64, |acc, r| acc.checked_add(r.length))
                .and_then(|c| c.checked_mul(self.cluster))
            else {
                rollback(self);
                return Err(inv("NTFS_MFT_FULL: $MFT size overflow"));
            };
            self.mft_alloc_bytes = new_alloc;
            new_bytes = new_alloc;
        }

        let new_records = (new_bytes / rs).min(u32::MAX as u64);
        if new_records <= self.mft_records {
            rollback(self);
            return Err(inv(format!(
                "NTFS_MFT_FULL: all {} initialized $MFT records are in use and $MFT cannot grow further",
                self.mft_records
            )));
        }
        let aligned_new_bytes = new_records.saturating_mul(rs);

        let needed_bm_bytes = new_records.div_ceil(64).saturating_mul(8);
        let mut bm_resized = false;
        let mut bm_runs_changed = false;
        if needed_bm_bytes > self.mftbm.len() as u64 {
            if needed_bm_bytes > MAX_BITMAP_BYTES {
                rollback(self);
                return Err(inv("NTFS_MFT_FULL: $MFT:$BITMAP exceeds maximum size"));
            }
            if let Some(mut bm_runs) = self.mftbm_runs.clone() {
                if needed_bm_bytes > self.mftbm_alloc_bytes {
                    let extra_bytes = needed_bm_bytes - self.mftbm_alloc_bytes;
                    let extra_clusters = extra_bytes.div_ceil(self.cluster);
                    let ext = match self.alloc_preferred_after(&bm_runs, extra_clusters) {
                        Ok(ext) => ext,
                        Err(_) => {
                            rollback(self);
                            return Err(inv(
                                "NTFS_MFT_FULL: no free clusters remain to grow $MFT:$BITMAP",
                            ));
                        }
                    };
                    if let Err(e) = append_runs(&mut bm_runs, &ext) {
                        rollback(self);
                        return Err(e);
                    }
                    self.mftbm_alloc_bytes = bm_runs
                        .iter()
                        .map(|r| r.length)
                        .sum::<u64>()
                        .saturating_mul(self.cluster);
                    bm_runs_changed = true;
                }
                self.mftbm_runs = Some(bm_runs);
            }
            self.mftbm.resize(needed_bm_bytes as usize, 0);
            self.mftbm_dirty = true;
            bm_resized = true;
        }

        let mft_extents = match runs_to_extents(&self.mft_runs) {
            Ok(ext) => ext,
            Err(e) => {
                rollback(self);
                return Err(e);
            }
        };
        let attrs = match parse_attrs(&rec0_snap) {
            Ok(a) => a,
            Err(e) => {
                rollback(self);
                return Err(e);
            }
        };
        let mut blobs = Vec::with_capacity(attrs.len());
        for a in &attrs {
            let raw = match attr_bytes(&rec0_snap, a) {
                Ok(b) => b.to_vec(),
                Err(e) => {
                    rollback(self);
                    return Err(e);
                }
            };
            if a.ty == AT_DATA && a.name.is_empty() && a.nonres {
                let data_id = match g16(&raw, 0x0E) {
                    Ok(id) => id,
                    Err(e) => {
                        rollback(self);
                        return Err(e);
                    }
                };
                let rebuilt = match attr_nonresident(
                    AT_DATA,
                    &[],
                    data_id,
                    &mft_extents,
                    self.cluster,
                    aligned_new_bytes,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        rollback(self);
                        return Err(e);
                    }
                };
                blobs.push(rebuilt);
            } else if a.ty == AT_BITMAP && a.name.is_empty() && (bm_resized || bm_runs_changed) {
                let bm_id = match g16(&raw, 0x0E) {
                    Ok(id) => id,
                    Err(e) => {
                        rollback(self);
                        return Err(e);
                    }
                };
                let rebuilt = match &self.mftbm_runs {
                    Some(bm_runs) => {
                        let bm_ext = match runs_to_extents(bm_runs) {
                            Ok(ext) => ext,
                            Err(e) => {
                                rollback(self);
                                return Err(e);
                            }
                        };
                        match attr_nonresident(
                            AT_BITMAP,
                            &[],
                            bm_id,
                            &bm_ext,
                            self.cluster,
                            self.mftbm.len() as u64,
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                rollback(self);
                                return Err(e);
                            }
                        }
                    }
                    None => attr_resident(AT_BITMAP, &[], bm_id, false, &self.mftbm),
                };
                blobs.push(rebuilt);
            } else {
                blobs.push(raw);
            }
        }
        let rebuilt_rec0 = match self.rebuild(&rec0_snap, blobs) {
            Ok(Some(r)) => r,
            Ok(None) => {
                rollback(self);
                return Err(inv(
                    "NTFS_MFT_FULL: $MFT record 0 cannot fit the extended runlist or bitmap without an $ATTRIBUTE_LIST",
                ));
            }
            Err(e) => {
                rollback(self);
                return Err(e);
            }
        };

        if aligned_new_bytes > old_bytes {
            let zero_len = match usize::try_from(aligned_new_bytes - old_bytes) {
                Ok(n) => n,
                Err(_) => {
                    rollback(self);
                    return Err(inv("NTFS_MFT_FULL: $MFT growth chunk overflow"));
                }
            };
            let zeros = vec![0u8; zero_len];
            if let Err(e) = stream_writes(
                &self.mft_runs,
                self.cluster,
                old_bytes,
                &zeros,
                &mut self.mft_zero_writes,
            ) {
                rollback(self);
                return Err(e);
            }
        }
        self.mft_data_bytes = aligned_new_bytes;
        self.mft_init_bytes = aligned_new_bytes;
        self.mft_records = new_records;
        self.store_rec(REC_MFT, rebuilt_rec0);
        Ok(())
    }

    /// Allocate a free MFT record (growing `$MFT` if needed) and return `(record, fresh buffer)`.
    fn alloc_record(&mut self, io: &mut SliceIo) -> Result<(u64, Vec<u8>)> {
        let n = loop {
            if let Some(found) = (FIRST_USER_REC..self.mft_records).find(|&n| !self.mftbm_get(n)) {
                break found;
            }
            self.grow_mft()?;
        };
        let (seq, usn) = if n < self.initial_mft_records {
            let raw = self.read_raw_rec(io, n)?;
            let mut old = raw.clone();
            if raw.get(0..4) == Some(b"FILE".as_slice())
                && unseal(&mut old, "free MFT record").is_ok()
            {
                let s = g16(&old, 0x10)?;
                let usa = usize::from(g16(&old, 4)?);
                (if s == 0 { 1 } else { s }, g16(&old, usa).unwrap_or(0))
            } else {
                (1, 0)
            }
        } else {
            (1, 0)
        };
        self.mftbm_set(n, true)?;
        let rec = self.fresh_record(n, seq, usn)?;
        Ok((n, rec))
    }

    fn fresh_record(&self, n: u64, seq: u16, usn: u16) -> Result<Vec<u8>> {
        let rs = self.rec_size;
        let usa_count = rs / 512 + 1;
        let usa_off = 0x30usize;
        let first = (usa_off + usa_count * 2).next_multiple_of(8);
        let mut b = vec![0u8; rs];
        put(&mut b, 0, b"FILE")?;
        p16(&mut b, 4, usa_off as u16)?;
        p16(&mut b, 6, usa_count as u16)?;
        p16(&mut b, 0x10, seq)?;
        p16(&mut b, 0x12, 1)?;
        p16(&mut b, 0x14, first as u16)?;
        p32(&mut b, 0x1C, rs as u32)?;
        p32(&mut b, 0x2C, (n & 0xFFFF_FFFF) as u32)?;
        p16(&mut b, usa_off, usn)?;
        p32(&mut b, first, AT_END)?;
        p32(&mut b, 0x18, (first + 8) as u32)?;
        Ok(b)
    }

    fn next_instance(rec: &mut [u8]) -> Result<u16> {
        let id = g16(rec, 0x28)?;
        p16(rec, 0x28, id.wrapping_add(1))?;
        Ok(id)
    }

    /// Rebuild a record body from attribute blobs (sorted by type, then name). `None` if too big.
    fn rebuild(&self, old: &[u8], mut attrs: Vec<Vec<u8>>) -> Result<Option<Vec<u8>>> {
        let first = usize::from(g16(old, 0x14)?);
        attrs.sort_by(|a, b| {
            let ta = g32(a, 0).unwrap_or(0);
            let tb = g32(b, 0).unwrap_or(0);
            ta.cmp(&tb).then_with(|| attr_name(a).cmp(&attr_name(b)))
        });
        let body: usize = attrs.iter().map(Vec::len).sum();
        if first + body + 8 > self.rec_size {
            return Ok(None);
        }
        let mut out = vec![0u8; self.rec_size];
        put(&mut out, 0, sub(old, 0, first)?)?;
        let mut pos = first;
        for a in &attrs {
            put(&mut out, pos, a)?;
            pos += a.len();
        }
        p32(&mut out, pos, AT_END)?;
        pos += 8;
        p32(&mut out, 0x18, pos as u32)?;
        Ok(Some(out))
    }

    fn std_info(&self, attrs: u32, security_id: u32, now: u64) -> Vec<u8> {
        let mut b = vec![0u8; 72];
        for i in 0..4 {
            b[i * 8..i * 8 + 8].copy_from_slice(&now.to_le_bytes());
        }
        b[0x20..0x24].copy_from_slice(&attrs.to_le_bytes());
        b[0x34..0x38].copy_from_slice(&security_id.to_le_bytes());
        b
    }

    #[allow(clippy::too_many_arguments)]
    fn file_name_value(
        &self,
        parent: u64,
        name: &[u16],
        ns: u8,
        alloc: u64,
        size: u64,
        attrs: u32,
        now: u64,
    ) -> Vec<u8> {
        let mut b = vec![0u8; 0x42 + name.len() * 2];
        b[0..8].copy_from_slice(&parent.to_le_bytes());
        for i in 0..4 {
            b[8 + i * 8..16 + i * 8].copy_from_slice(&now.to_le_bytes());
        }
        b[0x28..0x30].copy_from_slice(&alloc.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&size.to_le_bytes());
        b[0x38..0x3C].copy_from_slice(&attrs.to_le_bytes());
        b[0x40] = name.len() as u8;
        b[0x41] = ns;
        b[0x42..].copy_from_slice(&units_bytes(name));
        b
    }

    /// Build the unnamed `$DATA` attribute for `data` (resident when `resident`), allocating
    /// clusters when non-resident. Returns `(attr, allocated_size, extents)`.
    fn build_data(&mut self, data: &[u8], resident: bool, id: u16) -> Result<BuiltData> {
        if resident {
            let a = attr_resident(AT_DATA, &[], id, false, data);
            return Ok((a, (data.len() as u64).next_multiple_of(8), Vec::new()));
        }
        let n = (data.len() as u64).div_ceil(self.cluster);
        let ext = self.alloc_clusters(n)?;
        let a = attr_nonresident(AT_DATA, &[], id, &ext, self.cluster, data.len() as u64)?;
        Ok((a, n.saturating_mul(self.cluster), ext))
    }

    fn queue_data(&mut self, ext: &[(u64, u64)], data: &[u8]) -> Result<()> {
        let mut pos = 0usize;
        for &(lcn, len) in ext {
            let bytes = usize::try_from(len.saturating_mul(self.cluster)).map_err(|_| trunc())?;
            let mut chunk = vec![0u8; bytes];
            let take = bytes.min(data.len().saturating_sub(pos));
            put(&mut chunk, 0, sub(data, pos, take)?)?;
            pos += take;
            let off = lcn.checked_mul(self.cluster).ok_or_else(trunc)?;
            self.data_writes.push((off, chunk));
        }
        Ok(())
    }

    fn security_id_of(rec: &[u8]) -> u32 {
        parse_attrs(rec)
            .ok()
            .and_then(|attrs| {
                let si = find(&attrs, AT_SI, &[])?;
                let v = res_value(rec, si).ok()?;
                if v.len() >= 72 {
                    g32(v, 0x34).ok()
                } else {
                    None
                }
            })
            .unwrap_or(0)
    }

    fn file_attrs_of(rec: &[u8]) -> u32 {
        parse_attrs(rec)
            .ok()
            .and_then(|attrs| {
                let si = find(&attrs, AT_SI, &[])?;
                g32(res_value(rec, si).ok()?, 0x20).ok()
            })
            .unwrap_or(0)
    }

    // ----------------------------------------------------------------------------------------
    // $I30 index handling
    // ----------------------------------------------------------------------------------------

    fn open_index(&mut self, io: &mut SliceIo, dir: u64) -> Result<DirIndex> {
        let rec = self.load_rec(io, dir)?;
        if g16(&rec, 0x16)? & REC_IS_DIR == 0 {
            return Err(inv(format!("MFT record {dir} is not a directory")));
        }
        let attrs = parse_attrs(&rec)?;
        if find(&attrs, AT_ATTR_LIST, &[]).is_some() {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: directory MFT record {dir} uses an $ATTRIBUTE_LIST"
            )));
        }
        let name = i30();
        let ir = find(&attrs, AT_INDEX_ROOT, &name)
            .ok_or_else(|| inv(format!("directory MFT record {dir} lacks $INDEX_ROOT:$I30")))?;
        let ir_id = g16(&rec, ir.off + 0x0E)?;
        let v = res_value(&rec, ir)?;
        if g32(v, 0)? != AT_FILE_NAME || g32(v, 4)? != 1 {
            return Err(inv(
                "directory $I30 index is not a $FILE_NAME collation index",
            ));
        }
        let block_size = g32(v, 8)? as usize;
        if !block_size.is_power_of_two() || !(512..=65_536).contains(&block_size) {
            return Err(inv("directory $I30 index block size is invalid"));
        }
        let eoff = g32(v, 0x10)? as usize;
        let ilen = g32(v, 0x14)? as usize;
        if eoff < 0x10 || ilen < eoff {
            return Err(inv("directory $INDEX_ROOT header is malformed"));
        }
        let area = sub(v, 0x10 + eoff, ilen - eoff)?;
        let root_entries = parse_entries(area)?;
        let root_large = g8(v, 0x1C)? & 1 != 0;
        let mut ia_runs = Vec::new();
        let mut ia_alloc_bytes = 0u64;
        let mut ia_data_size = 0u64;
        let mut ia_id = None;
        if let Some(ia) = find(&attrs, AT_INDEX_ALLOC, &name) {
            let info = nr_info(&rec, ia)?;
            ia_alloc_bytes = info
                .runs
                .iter()
                .try_fold(0u64, |acc, r| acc.checked_add(r.length))
                .and_then(|c| c.checked_mul(self.cluster))
                .ok_or_else(trunc)?;
            ia_data_size = info.data_size;
            ia_runs = info.runs;
            ia_id = Some(g16(&rec, ia.off + 0x0E)?);
        } else if root_large {
            return Err(inv("large $I30 index lacks $INDEX_ALLOCATION"));
        }
        let mut bm = Vec::new();
        let mut bm_runs = None;
        let mut bm_alloc_bytes = 0u64;
        let mut bm_id = None;
        if let Some(bm_attr) = find(&attrs, AT_BITMAP, &name) {
            bm_id = Some(g16(&rec, bm_attr.off + 0x0E)?);
            if bm_attr.nonres {
                let info = nr_info(&rec, bm_attr)?;
                if info.data_size > MAX_BITMAP_BYTES {
                    return Err(inv("directory $BITMAP:$I30 is too large"));
                }
                bm_alloc_bytes = info
                    .runs
                    .iter()
                    .try_fold(0u64, |acc, r| acc.checked_add(r.length))
                    .and_then(|c| c.checked_mul(self.cluster))
                    .ok_or_else(trunc)?;
                bm = read_stream(io, &info.runs, self.cluster, 0, info.data_size)?;
                bm_runs = Some(info.runs);
            } else {
                bm = res_value(&rec, bm_attr)?.to_vec();
            }
        } else if root_large {
            return Err(inv("large $I30 index lacks $BITMAP:$I30"));
        }
        let vcn_unit = if block_size as u64 >= self.cluster {
            self.cluster
        } else {
            512
        };
        let vcn_step = (block_size as u64) / vcn_unit;
        if vcn_step == 0 {
            return Err(inv("directory $I30 VCN step is invalid"));
        }
        Ok(DirIndex {
            dir,
            ir_id,
            root_hdr: sub(v, 0, 0x10)?.to_vec(),
            root_entries,
            root_large,
            root_dirty: false,
            block_size,
            vcn_unit,
            vcn_step,
            ia_runs,
            ia_alloc_bytes,
            ia_data_size,
            ia_id,
            ia_dirty: false,
            bm,
            bm_runs,
            bm_alloc_bytes,
            bm_id,
            bm_dirty: false,
            blocks: BTreeMap::new(),
            freed_vcns: BTreeSet::new(),
            zero_writes: Vec::new(),
            expanded: false,
        })
    }

    fn load_block(&self, io: &mut SliceIo, ix: &mut DirIndex, vcn: u64) -> Result<()> {
        if ix.blocks.contains_key(&vcn) {
            return Ok(());
        }
        let off = vcn.checked_mul(ix.vcn_unit).ok_or_else(trunc)?;
        let mut raw = read_stream(io, &ix.ia_runs, self.cluster, off, ix.block_size as u64)?;
        if raw.get(0..4) != Some(b"INDX".as_slice()) {
            return Err(inv(format!(
                "directory MFT record {} INDX block at VCN {vcn} has no INDX signature",
                ix.dir
            )));
        }
        unseal(&mut raw, "INDX block")?;
        if g64(&raw, 0x10)? != vcn {
            return Err(inv("INDX block VCN field does not match its position"));
        }
        let eoff = g32(&raw, 0x18)? as usize;
        let ilen = g32(&raw, 0x1C)? as usize;
        let alloc = g32(&raw, 0x20)? as usize;
        if eoff < 0x10 || ilen < eoff || 0x18 + alloc > raw.len() || ilen > alloc {
            return Err(inv("INDX block header is malformed"));
        }
        let entries = parse_entries(sub(&raw, 0x18 + eoff, ilen - eoff)?)?;
        ix.blocks.insert(
            vcn,
            IndxBlock {
                prefix: sub(&raw, 0, 0x18 + eoff)?.to_vec(),
                entries,
                capacity: alloc - eoff,
                dirty: false,
            },
        );
        Ok(())
    }

    fn node_entries(ix: &DirIndex, node: NodeId) -> Result<&Vec<Entry>> {
        match node {
            NodeId::Root => Ok(&ix.root_entries),
            NodeId::Block(v) => ix
                .blocks
                .get(&v)
                .map(|b| &b.entries)
                .ok_or_else(|| inv("INDX block not loaded")),
        }
    }

    fn node_entries_mut(ix: &mut DirIndex, node: NodeId) -> Result<&mut Vec<Entry>> {
        match node {
            NodeId::Root => {
                ix.root_dirty = true;
                Ok(&mut ix.root_entries)
            }
            NodeId::Block(v) => {
                let b = ix
                    .blocks
                    .get_mut(&v)
                    .ok_or_else(|| inv("INDX block not loaded"))?;
                b.dirty = true;
                Ok(&mut b.entries)
            }
        }
    }

    /// Descend the B-tree looking for `name`, also returning the `(parent, child_entry_idx)` path.
    fn locate_path(
        &self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        name: &[u16],
    ) -> Result<(Loc, Vec<(NodeId, usize)>)> {
        let mut node = NodeId::Root;
        let mut path = Vec::new();
        for _ in 0..MAX_INDEX_DEPTH {
            let entries = Self::node_entries(ix, node)?;
            let mut descend = None;
            let mut result = None;
            for (i, e) in entries.iter().enumerate() {
                if e.is_last() {
                    match e.sub_vcn() {
                        Some(v) => descend = Some((i, v)),
                        None => result = Some(Loc::Insert(node, i)),
                    }
                    break;
                }
                let en = e.name()?;
                if self.names_eq(name, &en) {
                    result = Some(Loc::Found(node, i));
                    break;
                }
                if self.collate(name, &en) == Ordering::Less {
                    match e.sub_vcn() {
                        Some(v) => descend = Some((i, v)),
                        None => result = Some(Loc::Insert(node, i)),
                    }
                    break;
                }
            }
            if let Some(r) = result {
                return Ok((r, path));
            }
            let (idx, v) =
                descend.ok_or_else(|| inv("NTFS index node lacks a terminating entry"))?;
            self.load_block(io, ix, v)?;
            path.push((node, idx));
            node = NodeId::Block(v);
        }
        Err(inv("NTFS $I30 index is deeper than the safety bound"))
    }

    fn locate(&self, io: &mut SliceIo, ix: &mut DirIndex, name: &[u16]) -> Result<Loc> {
        Ok(self.locate_path(io, ix, name)?.0)
    }

    fn lookup(&self, io: &mut SliceIo, ix: &mut DirIndex, name: &[u16]) -> Result<Option<Entry>> {
        match self.locate(io, ix, name)? {
            Loc::Found(node, i) => Ok(Self::node_entries(ix, node)?.get(i).cloned()),
            Loc::Insert(..) => Ok(None),
        }
    }

    fn block_used(ix: &DirIndex, vcn: u64) -> Result<(usize, usize)> {
        let b = ix.blocks.get(&vcn).ok_or_else(trunc)?;
        let used: usize = b.entries.iter().map(|e| e.raw.len()).sum();
        Ok((used, b.capacity))
    }

    /// Return the current depth of the B-tree (0 = resident root, 1 = root -> leaf INDX, ...).
    fn tree_depth(&self, io: &mut SliceIo, ix: &mut DirIndex) -> Result<usize> {
        let mut depth = 0usize;
        let mut cur = ix.root_entries.last().and_then(Entry::sub_vcn);
        while let Some(v) = cur {
            depth += 1;
            if depth > MAX_INDEX_DEPTH {
                return Err(inv("NTFS $I30 index is deeper than the safety bound"));
            }
            self.load_block(io, ix, v)?;
            cur = ix
                .blocks
                .get(&v)
                .ok_or_else(trunc)?
                .entries
                .last()
                .and_then(Entry::sub_vcn);
        }
        Ok(depth)
    }

    /// Rebuild the directory MFT record from `dir_rec` and the in-memory `ix` state.
    /// Returns `Ok(None)` when the resulting record exceeds `self.rec_size`.
    fn build_dir_rec(&self, dir_rec: &[u8], ix: &DirIndex) -> Result<Option<Vec<u8>>> {
        let attrs = parse_attrs(dir_rec)?;
        let name = i30();
        let mut blobs = Vec::with_capacity(attrs.len() + 2);
        let mut raw_ia = None;
        let mut raw_bm = None;
        for a in &attrs {
            if a.name == name && a.ty == AT_INDEX_ROOT {
                continue;
            }
            if a.name == name && a.ty == AT_INDEX_ALLOC {
                raw_ia = Some(attr_bytes(dir_rec, a)?.to_vec());
                continue;
            }
            if a.name == name && a.ty == AT_BITMAP {
                raw_bm = Some(attr_bytes(dir_rec, a)?.to_vec());
                continue;
            }
            blobs.push(attr_bytes(dir_rec, a)?.to_vec());
        }
        blobs.push(attr_resident(
            AT_INDEX_ROOT,
            &name,
            ix.ir_id,
            false,
            &root_value(&ix.root_hdr, &ix.root_entries, ix.root_large)?,
        ));
        if ix.root_large || !ix.ia_runs.is_empty() {
            if ix.ia_dirty || raw_ia.is_none() {
                let ia_id = ix
                    .ia_id
                    .ok_or_else(|| inv("large $I30 index lacks $INDEX_ALLOCATION attribute id"))?;
                let ext = runs_to_nonsparse_extents(
                    &ix.ia_runs,
                    "NTFS_INDEX_SPLIT_UNSUPPORTED: sparse $INDEX_ALLOCATION stream cannot be grown safely (0 bytes written)",
                )?;
                blobs.push(attr_nonresident(
                    AT_INDEX_ALLOC,
                    &name,
                    ia_id,
                    &ext,
                    self.cluster,
                    ix.ia_data_size,
                )?);
            } else if let Some(b) = raw_ia {
                blobs.push(b);
            }
            if ix.bm_dirty || raw_bm.is_none() {
                let bm_id = ix
                    .bm_id
                    .ok_or_else(|| inv("large $I30 index lacks $BITMAP:$I30 attribute id"))?;
                match &ix.bm_runs {
                    Some(bm_runs) => {
                        let bm_ext = runs_to_nonsparse_extents(
                            bm_runs,
                            "NTFS_INDEX_SPLIT_UNSUPPORTED: sparse $BITMAP:$I30 stream cannot be grown safely (0 bytes written)",
                        )?;
                        blobs.push(attr_nonresident(
                            AT_BITMAP,
                            &name,
                            bm_id,
                            &bm_ext,
                            self.cluster,
                            ix.bm.len() as u64,
                        )?);
                    }
                    None => blobs.push(attr_resident(AT_BITMAP, &name, bm_id, false, &ix.bm)),
                }
            } else if let Some(b) = raw_bm {
                blobs.push(b);
            }
        }
        self.rebuild(dir_rec, blobs)
    }

    fn root_fits(&mut self, io: &mut SliceIo, ix: &DirIndex) -> Result<bool> {
        let dir_rec = self.load_rec(io, ix.dir)?;
        Ok(self.build_dir_rec(&dir_rec, ix)?.is_some())
    }

    /// Promote a resident `$BITMAP:$I30` to non-resident when the directory record is tight.
    fn promote_bm_nonres(&mut self, ix: &mut DirIndex) -> Result<()> {
        if ix.bm_runs.is_some() {
            return Ok(());
        }
        let len = (ix.bm.len() as u64).max(8);
        let clusters = len.div_ceil(self.cluster);
        let ext = self.alloc_clusters(clusters)?;
        let mut runs = Vec::new();
        append_runs(&mut runs, &ext)?;
        ix.bm_alloc_bytes = clusters.checked_mul(self.cluster).ok_or_else(trunc)?;
        let zeros = vec![0u8; usize::try_from(ix.bm_alloc_bytes).map_err(|_| trunc())?];
        stream_writes(&runs, self.cluster, 0, &zeros, &mut ix.zero_writes)?;
        ix.bm_runs = Some(runs);
        ix.bm_dirty = true;
        Ok(())
    }

    /// Allocate a free `INDX` block VCN, reusing cleared `$BITMAP:$I30` bits before extending
    /// `$INDEX_ALLOCATION` and growing `$BITMAP:$I30`.
    fn alloc_indx_vcn(&mut self, ix: &mut DirIndex) -> Result<u64> {
        let bs = ix.block_size as u64;
        let max_slots = ix.ia_alloc_bytes / bs;
        for slot in 0..max_slots {
            let used = ix
                .bm
                .get((slot / 8) as usize)
                .is_some_and(|b| b & (1 << (slot % 8)) != 0);
            if used {
                continue;
            }
            let byte_off = slot.checked_mul(bs).ok_or_else(trunc)?;
            let mapped = map_stream(&ix.ia_runs, self.cluster, byte_off, bs)?;
            if mapped.iter().all(|&(abs, _, _)| abs.is_some()) {
                let needed_bm = (slot + 1).div_ceil(64).saturating_mul(8) as usize;
                if needed_bm > ix.bm.len() {
                    ix.bm.resize(needed_bm, 0);
                }
                ix.bm[(slot / 8) as usize] |= 1 << (slot % 8);
                ix.bm_dirty = true;
                self.grow_bm_runs_if_needed(ix)?;
                let vcn = slot.checked_mul(ix.vcn_step).ok_or_else(trunc)?;
                ix.freed_vcns.remove(&vcn);
                return Ok(vcn);
            }
        }
        // Extend $INDEX_ALLOCATION by enough clusters to hold at least one INDX block.
        runs_to_nonsparse_extents(
            &ix.ia_runs,
            "NTFS_INDEX_SPLIT_UNSUPPORTED: sparse $INDEX_ALLOCATION stream cannot be grown safely (0 bytes written)",
        )?;
        let clusters = bs.div_ceil(self.cluster);
        let old_alloc = ix.ia_alloc_bytes;
        let new_slot = old_alloc / bs;
        let ext = self.alloc_preferred_after(&ix.ia_runs, clusters)?;
        append_runs(&mut ix.ia_runs, &ext)?;
        let added_bytes = clusters.checked_mul(self.cluster).ok_or_else(trunc)?;
        ix.ia_alloc_bytes = old_alloc.checked_add(added_bytes).ok_or_else(trunc)?;
        ix.ia_data_size = ix.ia_alloc_bytes;
        ix.ia_dirty = true;
        // Zero-fill newly appended clusters so unused sub-cluster slots remain clean.
        let zero_len = usize::try_from(added_bytes).map_err(|_| trunc())?;
        let zeros = vec![0u8; zero_len];
        stream_writes(
            &ix.ia_runs,
            self.cluster,
            old_alloc,
            &zeros,
            &mut ix.zero_writes,
        )?;
        let needed_bm = (new_slot + 1).div_ceil(64).saturating_mul(8) as usize;
        if needed_bm > MAX_BITMAP_BYTES as usize {
            return Err(inv(
                "NTFS_INDEX_SPLIT_UNSUPPORTED: directory $BITMAP:$I30 exceeds maximum size (0 bytes written)",
            ));
        }
        if needed_bm > ix.bm.len() {
            ix.bm.resize(needed_bm, 0);
        }
        ix.bm[(new_slot / 8) as usize] |= 1 << (new_slot % 8);
        ix.bm_dirty = true;
        self.grow_bm_runs_if_needed(ix)?;
        let vcn = new_slot.checked_mul(ix.vcn_step).ok_or_else(trunc)?;
        ix.freed_vcns.remove(&vcn);
        ix.expanded = true;
        Ok(vcn)
    }

    fn grow_bm_runs_if_needed(&mut self, ix: &mut DirIndex) -> Result<()> {
        if let Some(mut bm_runs) = ix.bm_runs.clone()
            && ix.bm.len() as u64 > ix.bm_alloc_bytes
        {
            runs_to_nonsparse_extents(
                &bm_runs,
                "NTFS_INDEX_SPLIT_UNSUPPORTED: sparse $BITMAP:$I30 stream cannot be grown safely (0 bytes written)",
            )?;
            let extra = (ix.bm.len() as u64 - ix.bm_alloc_bytes).div_ceil(self.cluster);
            let ext = self.alloc_preferred_after(&bm_runs, extra)?;
            append_runs(&mut bm_runs, &ext)?;
            ix.bm_alloc_bytes = bm_runs
                .iter()
                .try_fold(0u64, |acc, r| acc.checked_add(r.length))
                .and_then(|c| c.checked_mul(self.cluster))
                .ok_or_else(trunc)?;
            ix.bm_runs = Some(bm_runs);
            ix.bm_dirty = true;
        }
        Ok(())
    }

    fn free_indx_vcn(&self, ix: &mut DirIndex, vcn: u64) {
        let slot = vcn / ix.vcn_step;
        if let Some(b) = ix.bm.get_mut((slot / 8) as usize) {
            *b &= !(1 << (slot % 8));
            ix.bm_dirty = true;
        }
        ix.blocks.remove(&vcn);
        ix.freed_vcns.insert(vcn);
    }

    /// Split a full `INDX` block (`vcn`) into left (kept at `vcn`) and right (newly allocated).
    /// Returns `(promoted_entry_pointing_at_left, right_vcn)`.
    fn split_indx_block(
        &mut self,
        ix: &mut DirIndex,
        vcn: u64,
        is_internal: bool,
    ) -> Result<(Entry, u64)> {
        let (entries, capacity) = {
            let b = ix.blocks.get(&vcn).ok_or_else(trunc)?;
            (b.entries.clone(), b.capacity)
        };
        let split_idx = pick_split_index(&entries, is_internal, capacity, false)?;
        let right_vcn = self.alloc_indx_vcn(ix)?;
        let (right_prefix, right_cap) = make_indx_prefix(ix.block_size, right_vcn, is_internal)?;
        let mut left_entries = entries[..split_idx].to_vec();
        let mid = entries[split_idx].clone();
        let left_end_sub = if is_internal {
            Some(
                mid.sub_vcn()
                    .ok_or_else(|| inv("internal NTFS index entry lacks subnode VCN"))?,
            )
        } else {
            None
        };
        left_entries.push(end_entry(left_end_sub)?);
        let right_entries = entries[split_idx + 1..].to_vec();
        let right_used: usize = right_entries.iter().map(|e| e.raw.len()).sum();
        if right_used > right_cap {
            return Err(inv(
                "NTFS_INDEX_SPLIT_UNSUPPORTED: split right INDX block exceeds capacity (0 bytes written)",
            ));
        }
        let promoted = mid.with_subnode(vcn)?;
        let left_blk = ix.blocks.get_mut(&vcn).ok_or_else(trunc)?;
        left_blk.entries = left_entries;
        left_blk.dirty = true;
        ix.blocks.insert(
            right_vcn,
            IndxBlock {
                prefix: right_prefix,
                entries: right_entries,
                capacity: right_cap,
                dirty: true,
            },
        );
        ix.expanded = true;
        Ok((promoted, right_vcn))
    }

    /// Split a full large `$INDEX_ROOT` into two new internal `INDX` blocks, increasing height by 1.
    fn split_root_node(&mut self, io: &mut SliceIo, ix: &mut DirIndex) -> Result<()> {
        let real_count = ix.root_entries.len().checked_sub(1).ok_or_else(trunc)?;
        if real_count < 3 {
            if ix.bm_runs.is_none() {
                self.promote_bm_nonres(ix)?;
                if self.root_fits(io, ix)? {
                    return Ok(());
                }
            }
            return Err(inv(
                "NTFS_INDEX_SPLIT_UNSUPPORTED: directory $INDEX_ROOT is full with too few entries to split (0 bytes written)",
            ));
        }
        if self.tree_depth(io, ix)? >= MAX_INDEX_DEPTH {
            return Err(inv(
                "NTFS_INDEX_SPLIT_UNSUPPORTED: directory $I30 index reached maximum depth (0 bytes written)",
            ));
        }
        let (_, cap_probe) = make_indx_prefix(ix.block_size, 0, true)?;
        let split_idx = pick_split_index(&ix.root_entries, true, cap_probe, true)?;
        let left_vcn = self.alloc_indx_vcn(ix)?;
        let right_vcn = self.alloc_indx_vcn(ix)?;
        let (left_prefix, left_cap) = make_indx_prefix(ix.block_size, left_vcn, true)?;
        let (right_prefix, right_cap) = make_indx_prefix(ix.block_size, right_vcn, true)?;
        let old_entries = ix.root_entries.clone();
        let mut left_entries = old_entries[..split_idx].to_vec();
        let mid = old_entries[split_idx].clone();
        let mid_sub = mid
            .sub_vcn()
            .ok_or_else(|| inv("large $INDEX_ROOT entry lacks subnode VCN"))?;
        left_entries.push(end_entry(Some(mid_sub))?);
        let right_entries = old_entries[split_idx + 1..].to_vec();
        let left_used: usize = left_entries.iter().map(|e| e.raw.len()).sum();
        let right_used: usize = right_entries.iter().map(|e| e.raw.len()).sum();
        if left_used > left_cap || right_used > right_cap {
            return Err(inv(
                "NTFS_INDEX_SPLIT_UNSUPPORTED: split internal INDX block exceeds capacity (0 bytes written)",
            ));
        }
        ix.blocks.insert(
            left_vcn,
            IndxBlock {
                prefix: left_prefix,
                entries: left_entries,
                capacity: left_cap,
                dirty: true,
            },
        );
        ix.blocks.insert(
            right_vcn,
            IndxBlock {
                prefix: right_prefix,
                entries: right_entries,
                capacity: right_cap,
                dirty: true,
            },
        );
        ix.root_entries = vec![mid.with_subnode(left_vcn)?, end_entry(Some(right_vcn))?];
        ix.root_dirty = true;
        ix.expanded = true;
        if !self.root_fits(io, ix)? {
            if ix.bm_runs.is_none() {
                self.promote_bm_nonres(ix)?;
            }
            if !self.root_fits(io, ix)? {
                return Err(inv(
                    "NTFS_INDEX_SPLIT_UNSUPPORTED: directory $INDEX_ROOT cannot fit the split root entry without an $ATTRIBUTE_LIST (0 bytes written)",
                ));
            }
        }
        Ok(())
    }

    /// Split an overflowing `INDX` block `start_vcn` and propagate promoted keys upward along `path`.
    fn split_up(
        &mut self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        mut cur_vcn: u64,
        mut cur_internal: bool,
        mut path: Vec<(NodeId, usize)>,
    ) -> Result<()> {
        loop {
            let (promoted, right_vcn) = self.split_indx_block(ix, cur_vcn, cur_internal)?;
            let (parent, parent_idx) = path
                .pop()
                .ok_or_else(|| inv("NTFS index split is missing its parent path"))?;
            {
                let entries = Self::node_entries_mut(ix, parent)?;
                let old_ptr = entries.get(parent_idx).cloned().ok_or_else(trunc)?;
                *entries.get_mut(parent_idx).ok_or_else(trunc)? =
                    old_ptr.with_subnode(right_vcn)?;
                entries.insert(parent_idx, promoted);
            }
            match parent {
                NodeId::Root => {
                    if !self.root_fits(io, ix)? {
                        self.split_root_node(io, ix)?;
                    }
                    return Ok(());
                }
                NodeId::Block(pvcn) => {
                    let (used, cap) = Self::block_used(ix, pvcn)?;
                    if used <= cap {
                        return Ok(());
                    }
                    cur_vcn = pvcn;
                    cur_internal = true;
                }
            }
        }
    }

    fn handle_overflow_at(
        &mut self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        node: NodeId,
        path: Vec<(NodeId, usize)>,
    ) -> Result<()> {
        match node {
            NodeId::Root => {
                if ix.root_large && !self.root_fits(io, ix)? {
                    self.split_root_node(io, ix)?;
                }
                Ok(())
            }
            NodeId::Block(vcn) => {
                let (used, cap) = Self::block_used(ix, vcn)?;
                if used > cap {
                    let is_internal = ix
                        .blocks
                        .get(&vcn)
                        .ok_or_else(trunc)?
                        .entries
                        .iter()
                        .any(|e| e.sub_vcn().is_some());
                    self.split_up(io, ix, vcn, is_internal, path)?;
                }
                Ok(())
            }
        }
    }

    /// Rebalance a non-root `INDX` block that just lost its last real entry (`entries.len() == 1`).
    fn rebalance_empty_node(
        &mut self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        mut cur_vcn: u64,
        mut path: Vec<(NodeId, usize)>,
    ) -> Result<()> {
        loop {
            let (parent, child_idx) = match path.pop() {
                Some(p) => p,
                None => return Ok(()),
            };
            let (cur_only_child, cur_cap) = {
                let b = ix.blocks.get(&cur_vcn).ok_or_else(trunc)?;
                if b.entries.len() != 1 {
                    return Ok(());
                }
                (b.entries[0].sub_vcn(), b.capacity)
            };
            let is_internal = cur_only_child.is_some();
            let parent_len = Self::node_entries(ix, parent)?.len();
            if parent_len == 1 {
                if parent == NodeId::Root {
                    if let Some(grandchild) = cur_only_child {
                        // Collapse degenerate single-child internal root wrapper.
                        let entries = Self::node_entries_mut(ix, NodeId::Root)?;
                        *entries.get_mut(0).ok_or_else(trunc)? = end_entry(Some(grandchild))?;
                        self.free_indx_vcn(ix, cur_vcn);
                        self.try_collapse_root_child(io, ix, grandchild)?;
                    }
                    return Ok(());
                }
                if let NodeId::Block(pvcn) = parent {
                    cur_vcn = pvcn;
                    continue;
                }
                return Ok(());
            }

            // Try merging with right sibling, then left sibling.
            if child_idx + 1 < parent_len {
                let (sep_entry, sib_vcn) = {
                    let pe = Self::node_entries(ix, parent)?;
                    (
                        pe[child_idx].clone(),
                        pe[child_idx + 1]
                            .sub_vcn()
                            .ok_or_else(|| inv("internal NTFS index node lacks subnode VCN"))?,
                    )
                };
                self.load_block(io, ix, sib_vcn)?;
                let demoted = match cur_only_child {
                    Some(c) => sep_entry.with_subnode(c)?,
                    None => sep_entry.without_subnode()?,
                };
                let (sib_used, sib_cap) = Self::block_used(ix, sib_vcn)?;
                if sib_used + demoted.raw.len() <= sib_cap {
                    let sib = ix.blocks.get_mut(&sib_vcn).ok_or_else(trunc)?;
                    sib.entries.insert(0, demoted);
                    sib.dirty = true;
                    Self::node_entries_mut(ix, parent)?.remove(child_idx);
                    self.free_indx_vcn(ix, cur_vcn);
                    if let NodeId::Block(pvcn) = parent {
                        if ix.blocks.get(&pvcn).ok_or_else(trunc)?.entries.len() == 1 {
                            cur_vcn = pvcn;
                            continue;
                        }
                    } else if ix.root_entries.len() == 1 {
                        self.try_collapse_root_child(io, ix, sib_vcn)?;
                    }
                    return Ok(());
                }
            }

            if child_idx > 0 {
                let (sep_entry, sib_vcn) = {
                    let pe = Self::node_entries(ix, parent)?;
                    (
                        pe[child_idx - 1].clone(),
                        pe[child_idx - 1]
                            .sub_vcn()
                            .ok_or_else(|| inv("internal NTFS index node lacks subnode VCN"))?,
                    )
                };
                self.load_block(io, ix, sib_vcn)?;
                let (sib_used, sib_cap) = Self::block_used(ix, sib_vcn)?;
                let demoted = match cur_only_child {
                    Some(_) => {
                        let old_end_sub = ix
                            .blocks
                            .get(&sib_vcn)
                            .ok_or_else(trunc)?
                            .entries
                            .last()
                            .and_then(Entry::sub_vcn)
                            .ok_or_else(|| inv("internal NTFS index block lacks end subnode"))?;
                        sep_entry.with_subnode(old_end_sub)?
                    }
                    None => sep_entry.without_subnode()?,
                };
                if sib_used + demoted.raw.len() <= sib_cap {
                    let sib = ix.blocks.get_mut(&sib_vcn).ok_or_else(trunc)?;
                    let end_idx = sib.entries.len() - 1;
                    sib.entries.insert(end_idx, demoted);
                    if let Some(c) = cur_only_child {
                        *sib.entries.last_mut().ok_or_else(trunc)? = end_entry(Some(c))?;
                    }
                    sib.dirty = true;
                    {
                        let pe = Self::node_entries_mut(ix, parent)?;
                        let cur_ptr = pe[child_idx].clone();
                        pe[child_idx] = cur_ptr.with_subnode(sib_vcn)?;
                        pe.remove(child_idx - 1);
                    }
                    self.free_indx_vcn(ix, cur_vcn);
                    if let NodeId::Block(pvcn) = parent {
                        if ix.blocks.get(&pvcn).ok_or_else(trunc)?.entries.len() == 1 {
                            cur_vcn = pvcn;
                            continue;
                        }
                    } else if ix.root_entries.len() == 1 {
                        self.try_collapse_root_child(io, ix, sib_vcn)?;
                    }
                    return Ok(());
                }
            }

            // Neither sibling could absorb the separator: borrow one entry from a sibling.
            if child_idx + 1 < parent_len {
                let (sep_entry, sib_vcn) = {
                    let pe = Self::node_entries(ix, parent)?;
                    (
                        pe[child_idx].clone(),
                        pe[child_idx + 1]
                            .sub_vcn()
                            .ok_or_else(|| inv("internal NTFS index node lacks subnode VCN"))?,
                    )
                };
                self.load_block(io, ix, sib_vcn)?;
                let sib_len = ix.blocks.get(&sib_vcn).ok_or_else(trunc)?.entries.len();
                if sib_len >= 3 {
                    let demoted = match cur_only_child {
                        Some(c) => sep_entry.with_subnode(c)?,
                        None => sep_entry.without_subnode()?,
                    };
                    let end_len = if is_internal { 24 } else { 16 };
                    if demoted.raw.len() + end_len <= cur_cap {
                        let borrowed = {
                            let sib = ix.blocks.get_mut(&sib_vcn).ok_or_else(trunc)?;
                            sib.dirty = true;
                            sib.entries.remove(0)
                        };
                        let cur_blk = ix.blocks.get_mut(&cur_vcn).ok_or_else(trunc)?;
                        cur_blk.dirty = true;
                        if is_internal {
                            let borrowed_sub = borrowed
                                .sub_vcn()
                                .ok_or_else(|| inv("internal NTFS index entry lacks subnode"))?;
                            cur_blk.entries = vec![demoted, end_entry(Some(borrowed_sub))?];
                        } else {
                            cur_blk.entries.insert(0, demoted);
                        }
                        Self::node_entries_mut(ix, parent)?[child_idx] =
                            borrowed.with_subnode(cur_vcn)?;
                        return self.handle_overflow_at(io, ix, parent, path);
                    }
                }
            }

            if child_idx > 0 {
                let (sep_entry, sib_vcn) = {
                    let pe = Self::node_entries(ix, parent)?;
                    (
                        pe[child_idx - 1].clone(),
                        pe[child_idx - 1]
                            .sub_vcn()
                            .ok_or_else(|| inv("internal NTFS index node lacks subnode VCN"))?,
                    )
                };
                self.load_block(io, ix, sib_vcn)?;
                let sib_len = ix.blocks.get(&sib_vcn).ok_or_else(trunc)?.entries.len();
                if sib_len >= 3 {
                    let (old_sib_end_sub, borrowed) = {
                        let sib = ix.blocks.get_mut(&sib_vcn).ok_or_else(trunc)?;
                        let end_sub = sib.entries.last().and_then(Entry::sub_vcn);
                        let b = sib.entries.remove(sib.entries.len() - 2);
                        if is_internal {
                            let bsub = b
                                .sub_vcn()
                                .ok_or_else(|| inv("internal NTFS index entry lacks subnode"))?;
                            *sib.entries.last_mut().ok_or_else(trunc)? = end_entry(Some(bsub))?;
                        }
                        sib.dirty = true;
                        (end_sub, b)
                    };
                    let demoted = match cur_only_child {
                        Some(_) => {
                            sep_entry.with_subnode(old_sib_end_sub.ok_or_else(|| {
                                inv("internal NTFS index block lacks end subnode")
                            })?)?
                        }
                        None => sep_entry.without_subnode()?,
                    };
                    let end_len = if is_internal { 24 } else { 16 };
                    if demoted.raw.len() + end_len <= cur_cap {
                        let cur_blk = ix.blocks.get_mut(&cur_vcn).ok_or_else(trunc)?;
                        cur_blk.dirty = true;
                        if let Some(c) = cur_only_child {
                            cur_blk.entries = vec![demoted, end_entry(Some(c))?];
                        } else {
                            cur_blk.entries.insert(0, demoted);
                        }
                        Self::node_entries_mut(ix, parent)?[child_idx - 1] =
                            borrowed.with_subnode(sib_vcn)?;
                        return self.handle_overflow_at(io, ix, parent, path);
                    }
                }
            }

            return Err(inv(
                "NTFS_INDEX_SPLIT_UNSUPPORTED: removing this entry could not rebalance the INDX node (0 bytes written)",
            ));
        }
    }

    /// When `$INDEX_ROOT` has only one child `child_vcn` and it is an internal node, move its
    /// entries into `$INDEX_ROOT` if they fit, decreasing the tree height by 1.
    fn try_collapse_root_child(
        &mut self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        child_vcn: u64,
    ) -> Result<()> {
        self.load_block(io, ix, child_vcn)?;
        let (child_entries, child_internal) = {
            let b = ix.blocks.get(&child_vcn).ok_or_else(trunc)?;
            let internal = b.entries.iter().any(|e| e.sub_vcn().is_some());
            (b.entries.clone(), internal)
        };
        if !child_internal {
            return Ok(());
        }
        let saved = ix.root_entries.clone();
        ix.root_entries = child_entries;
        if self.root_fits(io, ix)? {
            ix.root_dirty = true;
            self.free_indx_vcn(ix, child_vcn);
        } else {
            ix.root_entries = saved;
        }
        Ok(())
    }

    fn insert_entry(&mut self, io: &mut SliceIo, ix: &mut DirIndex, entry: Entry) -> Result<()> {
        let name = entry.name()?;
        let (loc, path) = self.locate_path(io, ix, &name)?;
        let (node, idx) = match loc {
            Loc::Found(..) => {
                return Err(inv(
                    "an entry with this name already exists in the directory",
                ));
            }
            Loc::Insert(n, i) => (n, i),
        };
        Self::node_entries_mut(ix, node)?.insert(idx, entry);
        if let NodeId::Block(v) = node {
            let (used, cap) = Self::block_used(ix, v)?;
            if used > cap {
                self.split_up(io, ix, v, false, path)?;
            }
        }
        Ok(())
    }

    /// Remove the entry for `name` that points at record `target`.
    fn remove_entry(
        &mut self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        name: &[u16],
        target: u64,
    ) -> Result<bool> {
        let (loc, path) = self.locate_path(io, ix, name)?;
        let (node, idx) = match loc {
            Loc::Found(n, i) => (n, i),
            Loc::Insert(..) => return Ok(false),
        };
        let entry = Self::node_entries(ix, node)?
            .get(idx)
            .cloned()
            .ok_or_else(trunc)?;
        if entry.mref() & 0x0000_FFFF_FFFF_FFFF != target {
            return Ok(false);
        }
        match entry.sub_vcn() {
            None => {
                let empty_vcn = {
                    let entries = Self::node_entries_mut(ix, node)?;
                    entries.remove(idx);
                    match node {
                        NodeId::Block(v) if entries.len() == 1 => Some(v),
                        _ => None,
                    }
                };
                if let Some(v) = empty_vcn {
                    self.rebalance_empty_node(io, ix, v, path)?;
                }
            }
            Some(left_child) => {
                // Locate both in-order predecessor (rightmost leaf of left child) and successor
                // (leftmost leaf of right child) so we avoid emptying a leaf or bloating the parent.
                let mut pred_path = path.clone();
                pred_path.push((node, idx));
                let mut pv = left_child;
                let mut depth = 0usize;
                loop {
                    self.load_block(io, ix, pv)?;
                    let b = ix.blocks.get(&pv).ok_or_else(trunc)?;
                    let last_idx = b.entries.len().checked_sub(1).ok_or_else(trunc)?;
                    match b.entries[last_idx].sub_vcn() {
                        Some(next) => {
                            pred_path.push((NodeId::Block(pv), last_idx));
                            pv = next;
                        }
                        None => break,
                    }
                    depth += 1;
                    if depth > MAX_INDEX_DEPTH {
                        return Err(inv("NTFS $I30 index is deeper than the safety bound"));
                    }
                }
                let right_child = Self::node_entries(ix, node)?
                    .get(idx + 1)
                    .and_then(Entry::sub_vcn)
                    .ok_or_else(|| inv("internal NTFS index node lacks sibling subnode VCN"))?;
                let mut succ_path = path;
                succ_path.push((node, idx + 1));
                let mut sv = right_child;
                depth = 0;
                loop {
                    self.load_block(io, ix, sv)?;
                    let b = ix.blocks.get(&sv).ok_or_else(trunc)?;
                    match b.entries.first().and_then(Entry::sub_vcn) {
                        Some(next) => {
                            succ_path.push((NodeId::Block(sv), 0));
                            sv = next;
                        }
                        None => break,
                    }
                    depth += 1;
                    if depth > MAX_INDEX_DEPTH {
                        return Err(inv("NTFS $I30 index is deeper than the safety bound"));
                    }
                }
                let pred_entries = &ix.blocks.get(&pv).ok_or_else(trunc)?.entries;
                let succ_entries = &ix.blocks.get(&sv).ok_or_else(trunc)?.entries;
                let pred_len = pred_entries.len();
                let succ_len = succ_entries.len();
                if pred_len < 2 && succ_len < 2 {
                    return Err(inv("NTFS index leaves beneath internal entry are empty"));
                }
                let pred_size = pred_entries
                    .get(pred_len.saturating_sub(2))
                    .map_or(usize::MAX, |e| e.raw.len());
                let succ_size = succ_entries.first().map_or(usize::MAX, |e| e.raw.len());
                let use_pred = match (pred_len >= 3, succ_len >= 3) {
                    (true, true) | (false, false) => {
                        pred_len >= 2 && (succ_len < 2 || pred_size <= succ_size)
                    }
                    (true, false) => true,
                    (false, true) => false,
                };
                let (leaf_vcn, leaf_path, rep_raw, leaf_empty) = if use_pred {
                    let leaf = Self::node_entries_mut(ix, NodeId::Block(pv))?;
                    let r = leaf.remove(leaf.len() - 2);
                    (pv, pred_path, r, leaf.len() == 1)
                } else {
                    let leaf = Self::node_entries_mut(ix, NodeId::Block(sv))?;
                    let r = leaf.remove(0);
                    (sv, succ_path, r, leaf.len() == 1)
                };
                let rep_name = rep_raw.name()?;
                let replacement = rep_raw.with_subnode(left_child)?;
                *Self::node_entries_mut(ix, node)?
                    .get_mut(idx)
                    .ok_or_else(trunc)? = replacement;
                if leaf_empty {
                    self.rebalance_empty_node(io, ix, leaf_vcn, leaf_path)?;
                }
                if let (Loc::Found(cur_node, _), cur_path) = self.locate_path(io, ix, &rep_name)? {
                    self.handle_overflow_at(io, ix, cur_node, cur_path)?;
                }
            }
        }
        Ok(true)
    }

    /// Replace the `$FILE_NAME` key of the entry for `name` -> `target` in place (same length).
    fn update_entry_key(
        &mut self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        name: &[u16],
        target: u64,
        key: &[u8],
    ) -> Result<()> {
        if let Loc::Found(node, idx) = self.locate(io, ix, name)? {
            let entries = Self::node_entries_mut(ix, node)?;
            let e = entries.get_mut(idx).ok_or_else(trunc)?;
            if e.mref() & 0x0000_FFFF_FFFF_FFFF == target {
                let klen = usize::from(g16(&e.raw, 0x0A)?);
                if klen == key.len() {
                    put(&mut e.raw, 0x10, key)?;
                }
            }
        }
        Ok(())
    }

    /// Serialize dirty index nodes and rebuild the directory MFT record when needed.
    /// A small root that no longer fits is promoted to `$INDEX_ALLOCATION` + `$BITMAP:$I30`.
    fn commit_index(&mut self, io: &mut SliceIo, mut ix: DirIndex) -> Result<bool> {
        let dir_rec = self.load_rec(io, ix.dir)?;
        let need_rec = ix.root_dirty || ix.ia_dirty || (ix.bm_dirty && ix.bm_runs.is_none());
        if need_rec {
            match self.build_dir_rec(&dir_rec, &ix)? {
                Some(r) => self.store_rec(ix.dir, r),
                None => {
                    if ix.root_large || !ix.ia_runs.is_empty() {
                        if ix.bm_runs.is_none() {
                            self.promote_bm_nonres(&mut ix)?;
                        }
                        match self.build_dir_rec(&dir_rec, &ix)? {
                            Some(r) => self.store_rec(ix.dir, r),
                            None => {
                                return Err(inv(
                                    "NTFS_INDEX_SPLIT_UNSUPPORTED: directory $INDEX_ROOT is full; splitting NTFS index root failed without an $ATTRIBUTE_LIST (0 bytes written)",
                                ));
                            }
                        }
                    } else {
                        self.promote_root(io, &mut ix, dir_rec)?;
                    }
                }
            }
        }
        self.data_writes.append(&mut ix.zero_writes);
        if ix.bm_dirty
            && let Some(bm_runs) = ix.bm_runs.clone()
        {
            let mut w = Vec::new();
            stream_writes(&bm_runs, self.cluster, 0, &ix.bm, &mut w)?;
            self.data_writes.extend(w);
        }
        let zeros = vec![0u8; ix.block_size];
        for &vcn in &ix.freed_vcns {
            let off = vcn.checked_mul(ix.vcn_unit).ok_or_else(trunc)?;
            let mut w = Vec::new();
            stream_writes(&ix.ia_runs, self.cluster, off, &zeros, &mut w)?;
            self.data_writes.extend(w);
        }
        for (&vcn, b) in &ix.blocks {
            if !b.dirty {
                continue;
            }
            let mut buf = vec![0u8; ix.block_size];
            put(&mut buf, 0, &b.prefix)?;
            let eoff = g32(&b.prefix, 0x18)? as usize;
            let mut pos = b.prefix.len();
            let has_subnode = b.entries.iter().any(|e| e.sub_vcn().is_some());
            for e in &b.entries {
                put(&mut buf, pos, &e.raw)?;
                pos += e.raw.len();
            }
            let ilen = pos - 0x18;
            if ilen - eoff > b.capacity {
                return Err(inv(
                    "NTFS_INDEX_SPLIT_UNSUPPORTED: INDX block overflow (0 bytes written)",
                ));
            }
            p32(&mut buf, 0x1C, ilen as u32)?;
            buf[0x24] = u8::from(has_subnode);
            seal(&mut buf)?;
            let off = vcn.checked_mul(ix.vcn_unit).ok_or_else(trunc)?;
            let mut w = Vec::new();
            stream_writes(&ix.ia_runs, self.cluster, off, &buf, &mut w)?;
            self.data_writes.extend(w);
        }
        Ok(ix.expanded)
    }

    /// Move all root entries into a new INDX leaf block at VCN 0 (splitting immediately if they
    /// exceed one block) and add `$INDEX_ALLOCATION:$I30` + `$BITMAP:$I30` to the directory record.
    fn promote_root(
        &mut self,
        io: &mut SliceIo,
        ix: &mut DirIndex,
        mut dir_rec: Vec<u8>,
    ) -> Result<()> {
        let bs = ix.block_size;
        let (prefix, capacity) = make_indx_prefix(bs, 0, false)?;
        let entries = std::mem::take(&mut ix.root_entries);
        let used: usize = entries.iter().map(|e| e.raw.len()).sum();
        let clusters = (bs as u64).div_ceil(self.cluster);
        let ext = self.alloc_clusters(clusters)?;
        let added_bytes = clusters.checked_mul(self.cluster).ok_or_else(trunc)?;
        let ia_id = Self::next_instance(&mut dir_rec)?;
        let bm_id = Self::next_instance(&mut dir_rec)?;
        self.store_rec(ix.dir, dir_rec);
        ix.ia_runs = Vec::new();
        append_runs(&mut ix.ia_runs, &ext)?;
        ix.ia_alloc_bytes = added_bytes;
        ix.ia_data_size = added_bytes;
        ix.ia_id = Some(ia_id);
        ix.ia_dirty = true;
        if added_bytes > bs as u64 {
            let zeros = vec![0u8; usize::try_from(added_bytes).map_err(|_| trunc())?];
            stream_writes(&ix.ia_runs, self.cluster, 0, &zeros, &mut ix.zero_writes)?;
        }
        let mut bmv = vec![0u8; 8];
        bmv[0] = 1;
        ix.bm = bmv;
        ix.bm_runs = None;
        ix.bm_alloc_bytes = 0;
        ix.bm_id = Some(bm_id);
        ix.bm_dirty = true;
        ix.root_entries = vec![end_entry(Some(0))?];
        ix.root_large = true;
        ix.root_dirty = true;
        ix.expanded = true;
        if used <= capacity {
            ix.blocks.insert(
                0,
                IndxBlock {
                    prefix,
                    entries,
                    capacity,
                    dirty: true,
                },
            );
        } else {
            ix.blocks.insert(
                0,
                IndxBlock {
                    prefix,
                    entries: vec![end_entry(None)?],
                    capacity,
                    dirty: true,
                },
            );
            for e in entries {
                if !e.is_last() {
                    self.insert_entry(io, ix, e)?;
                }
            }
        }
        let latest = self.load_rec(io, ix.dir)?;
        let rebuilt = self.build_dir_rec(&latest, ix)?.ok_or_else(|| {
            inv("NTFS_INDEX_SPLIT_UNSUPPORTED: directory record has no room for $INDEX_ALLOCATION (0 bytes written)")
        })?;
        self.store_rec(ix.dir, rebuilt);
        Ok(())
    }

    /// True when the directory index holds no entries (root and every reachable INDX block).
    fn index_is_empty(&self, io: &mut SliceIo, ix: &mut DirIndex) -> Result<bool> {
        let mut stack: Vec<NodeId> = vec![NodeId::Root];
        let mut seen = 0usize;
        while let Some(node) = stack.pop() {
            seen += 1;
            if seen > 4096 {
                return Err(inv("NTFS $I30 index has too many nodes"));
            }
            if let NodeId::Block(v) = node {
                self.load_block(io, ix, v)?;
            }
            for e in Self::node_entries(ix, node)? {
                if !e.is_last() {
                    return Ok(false);
                }
                if let Some(v) = e.sub_vcn() {
                    stack.push(NodeId::Block(v));
                }
            }
        }
        Ok(true)
    }

    // ----------------------------------------------------------------------------------------
    // Flush
    // ----------------------------------------------------------------------------------------

    fn flush(&mut self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut writes = Vec::new();
        // Zero-fill freshly extended $MFT space BEFORE writing newly allocated dirty records.
        writes.append(&mut self.mft_zero_writes);
        if self.mftbm_dirty {
            match self.mftbm_runs.clone() {
                Some(r) => {
                    let bytes = self.mftbm.clone();
                    stream_writes(&r, self.cluster, 0, &bytes, &mut writes)?;
                }
                None => {
                    let mut rec0 = self.records.get(&REC_MFT).cloned().ok_or_else(trunc)?;
                    let attrs = parse_attrs(&rec0)?;
                    let a = find(&attrs, AT_BITMAP, &[]).ok_or_else(trunc)?.clone();
                    let voff = usize::from(g16(&rec0, a.off + 0x14)?);
                    let vlen = g32(&rec0, a.off + 0x10)? as usize;
                    if vlen != self.mftbm.len() {
                        return Err(inv("$MFT:$BITMAP length changed unexpectedly"));
                    }
                    let bm = self.mftbm.clone();
                    put(&mut rec0, a.off + voff, &bm)?;
                    self.store_rec(REC_MFT, rec0);
                }
            }
        }
        let dirty: Vec<u64> = self.dirty_recs.iter().copied().collect();
        for n in dirty {
            let mut buf = self.records.get(&n).cloned().ok_or_else(trunc)?;
            seal(&mut buf)?;
            stream_writes(
                &self.mft_runs,
                self.cluster,
                self.rec_offset(n),
                &buf,
                &mut writes,
            )?;
            if n < self.mirr_records {
                stream_writes(
                    &self.mirr_runs,
                    self.cluster,
                    self.rec_offset(n),
                    &buf,
                    &mut writes,
                )?;
            }
        }
        for &c in &self.lcnbm_dirty {
            let start = c.saturating_mul(self.cluster);
            let end = (start + self.cluster).min(self.lcnbm.len() as u64);
            if start >= end {
                continue;
            }
            let chunk = sub(&self.lcnbm, start as usize, (end - start) as usize)?.to_vec();
            stream_writes(&self.lcnbm_runs, self.cluster, start, &chunk, &mut writes)?;
        }
        writes.append(&mut self.data_writes);
        Ok(writes)
    }

    // ----------------------------------------------------------------------------------------
    // Path resolution and checks
    // ----------------------------------------------------------------------------------------

    fn resolve_dir(&mut self, io: &mut SliceIo, parts: &[String]) -> Result<(u64, u16)> {
        let mut cur = REC_ROOT;
        let root = self.load_rec(io, REC_ROOT)?;
        let mut seq = g16(&root, 0x10)?;
        for p in parts {
            let units: Vec<u16> = p.encode_utf16().collect();
            let mut ix = self.open_index(io, cur)?;
            let e = self
                .lookup(io, &mut ix, &units)?
                .ok_or_else(|| inv(format!("parent directory component '{p}' does not exist")))?;
            let (n, rec) = self.load_ref(io, e.mref())?;
            if g16(&rec, 0x16)? & REC_IS_DIR == 0 {
                return Err(inv(format!("path component '{p}' is not a directory")));
            }
            cur = n;
            seq = g16(&rec, 0x10)?;
        }
        Ok((cur, seq))
    }

    fn check_target(&self, rec: &[u8], what: &str) -> Result<()> {
        let attrs = parse_attrs(rec)?;
        if find(&attrs, AT_ATTR_LIST, &[]).is_some() {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: {what} uses an $ATTRIBUTE_LIST (extension records)"
            )));
        }
        let fa = Self::file_attrs_of(rec);
        if fa & FA_ENCRYPTED != 0 || attrs.iter().any(|a| a.ty == AT_LOGGED_UTILITY) {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: {what} is EFS-encrypted; mount-free writes are refused"
            )));
        }
        if fa & FA_REPARSE != 0 || attrs.iter().any(|a| a.ty == AT_REPARSE) {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: {what} is a reparse point (symlink/junction/dedup)"
            )));
        }
        let fn_count = attrs
            .iter()
            .filter(|a| a.ty == AT_FILE_NAME)
            .filter_map(|a| res_value(rec, a).ok())
            .filter(|v| v.get(0x41).copied() != Some(NS_DOS))
            .count();
        if fn_count > 1 {
            return Err(inv(format!(
                "UNSUPPORTED_FEATURE: {what} has hard links; mount-free writes are refused"
            )));
        }
        Ok(())
    }
}

fn attr_name(a: &[u8]) -> Vec<u16> {
    let n = usize::from(a.get(9).copied().unwrap_or(0));
    let off = a
        .get(0x0A..0x0C)
        .map(|s| usize::from(u16::from_le_bytes([s[0], s[1]])))
        .unwrap_or(0);
    a.get(off..off + n * 2).map(utf16_units).unwrap_or_default()
}

fn root_value(hdr: &[u8], entries: &[Entry], large: bool) -> Result<Vec<u8>> {
    let body: Vec<u8> = entries.iter().flat_map(|e| e.raw.iter().copied()).collect();
    let total = 0x10 + body.len();
    let mut v = vec![0u8; 0x10 + total];
    put(&mut v, 0, sub(hdr, 0, 0x10)?)?;
    p32(&mut v, 0x10, 0x10)?;
    p32(&mut v, 0x14, total as u32)?;
    p32(&mut v, 0x18, total as u32)?;
    v[0x1C] = u8::from(large);
    put(&mut v, 0x20, &body)?;
    Ok(v)
}

/// Return every `$FILE_NAME` value (name units, namespace) whose parent is `parent`.
fn names_in(rec: &[u8], parent: u64) -> Result<Vec<(Vec<u16>, u8)>> {
    let mut out = Vec::new();
    for a in parse_attrs(rec)?.iter().filter(|a| a.ty == AT_FILE_NAME) {
        let v = res_value(rec, a)?;
        if g64(v, 0)? & 0x0000_FFFF_FFFF_FFFF != parent {
            continue;
        }
        let n = usize::from(g8(v, 0x40)?);
        out.push((utf16_units(sub(v, 0x42, n * 2)?), g8(v, 0x41)?));
    }
    Ok(out)
}

/// Execute an NTFS `put`, `mkdir`, or `rm` (dry-run when `apply` is false).
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute(
    path: &Path,
    offset: u64,
    len: u64,
    op: FsOp,
    parts: &[String],
    data: Option<&[u8]>,
    overwrite: bool,
    apply: bool,
) -> Result<FsWritePlan> {
    let mut io = if apply {
        SliceIo::open_rw(path, offset, len)?
    } else {
        SliceIo::open_ro(path, offset, len)?
    };
    let mut v = Ntfs::load(&mut io, len)?;
    let (parent_parts, leaf) = parts.split_at(parts.len() - 1);
    let leaf = leaf
        .first()
        .ok_or_else(|| Error::Usage("empty target path".into()))?;
    let name = validate_name(leaf)?;
    let (parent, parent_seq) = v.resolve_dir(&mut io, parent_parts)?;
    let parent_ref = parent | (u64::from(parent_seq) << 48);
    let parent_rec = v.load_rec(&mut io, parent)?;
    let mut ix = v.open_index(&mut io, parent)?;
    let existing = v.lookup(&mut io, &mut ix, &name)?;
    let now = now_filetime();
    let ns = if is_dos_name(leaf) {
        NS_WIN32_AND_DOS
    } else {
        NS_WIN32
    };

    let mut plan = FsWritePlan::blank(op, "ntfs", format_fs_path(parts));
    plan.unit_kind = "cluster";

    match op {
        FsOp::Put | FsOp::Mkdir => {
            if Ntfs::file_attrs_of(&parent_rec) & FA_ENCRYPTED != 0 {
                return Err(inv(
                    "UNSUPPORTED_FEATURE: parent directory is EFS-encrypted; new files would require EFS",
                ));
            }
        }
        FsOp::Rm => {}
    }

    match op {
        FsOp::Put => {
            let bytes = data.ok_or_else(|| Error::Usage("missing input file data".into()))?;
            plan.size_bytes = bytes.len() as u64;
            let resident_ok = bytes.len() <= v.rec_size / 2;
            if let Some(e) = existing {
                if !overwrite {
                    return Err(inv(format!(
                        "target '{}' already exists (pass --overwrite to replace)",
                        plan.target_path
                    )));
                }
                let (n, rec) = v.load_ref(&mut io, e.mref())?;
                if g16(&rec, 0x16)? & REC_IS_DIR != 0 {
                    return Err(inv(format!(
                        "target '{}' is a directory; cannot overwrite with a file",
                        plan.target_path
                    )));
                }
                v.check_target(&rec, "overwrite target")?;
                let attrs = parse_attrs(&rec)?;
                if let Some(old) = find(&attrs, AT_DATA, &[])
                    && old.nonres
                {
                    let info = nr_info(&rec, old)?;
                    v.free_runs(&info.runs)?;
                }
                let data_id = find(&attrs, AT_DATA, &[])
                    .map(|a| g16(&rec, a.off + 0x0E))
                    .transpose()?;
                let mut rec_mut = rec.clone();
                let id = match data_id {
                    Some(i) => i,
                    None => Ntfs::next_instance(&mut rec_mut)?,
                };
                let mut built = None;
                let modes: &[bool] = if resident_ok {
                    &[true, false]
                } else {
                    &[false]
                };
                for &resident in modes {
                    let snapshot = (v.lcnbm.clone(), v.lcnbm_dirty.clone(), v.allocated);
                    let (data_attr, alloc, ext) = v.build_data(bytes, resident, id)?;
                    let mut blobs = Vec::new();
                    let mut fn_keys = Vec::new();
                    for a in &attrs {
                        let raw = attr_bytes(&rec_mut, a)?.to_vec();
                        match (a.ty, a.name.is_empty()) {
                            (AT_DATA, true) => {}
                            (AT_SI, _) => {
                                let mut val = res_value(&rec_mut, a)?.to_vec();
                                for off in [0x08usize, 0x10, 0x18] {
                                    p64(&mut val, off, now)?;
                                }
                                let fa = g32(&val, 0x20)? | FA_ARCHIVE;
                                p32(&mut val, 0x20, fa)?;
                                let id = g16(&raw, 0x0E)?;
                                blobs.push(attr_resident(AT_SI, &[], id, false, &val));
                            }
                            (AT_FILE_NAME, _) => {
                                let mut val = res_value(&rec_mut, a)?.to_vec();
                                for off in [0x10usize, 0x18, 0x20] {
                                    p64(&mut val, off, now)?;
                                }
                                p64(&mut val, 0x28, alloc)?;
                                p64(&mut val, 0x30, bytes.len() as u64)?;
                                let id = g16(&raw, 0x0E)?;
                                blobs.push(attr_resident(AT_FILE_NAME, &[], id, true, &val));
                                fn_keys.push(val);
                            }
                            _ => blobs.push(raw),
                        }
                    }
                    blobs.push(data_attr);
                    match v.rebuild(&rec_mut, blobs)? {
                        Some(r) => {
                            built = Some((r, ext, fn_keys));
                            break;
                        }
                        None => {
                            v.lcnbm = snapshot.0;
                            v.lcnbm_dirty = snapshot.1;
                            v.allocated = snapshot.2;
                        }
                    }
                }
                let (new_rec, ext, fn_keys) = built.ok_or_else(|| {
                    inv("INSUFFICIENT_SPACE: the new $DATA runlist does not fit in the MFT record (volume too fragmented)")
                })?;
                v.queue_data(&ext, bytes)?;
                v.store_rec(n, new_rec);
                for key in fn_keys {
                    if g64(&key, 0)? & 0x0000_FFFF_FFFF_FFFF != parent {
                        continue;
                    }
                    let kn = usize::from(g8(&key, 0x40)?);
                    let kname = utf16_units(sub(&key, 0x42, kn * 2)?);
                    v.update_entry_key(&mut io, &mut ix, &kname, n, &key)?;
                }
                plan.overwritten = true;
                plan.allocated_inode = u32::try_from(n).ok();
            } else {
                let (n, mut rec) = v.alloc_record(&mut io)?;
                let seq = g16(&rec, 0x10)?;
                let sec = Ntfs::security_id_of(&parent_rec);
                let si_id = Ntfs::next_instance(&mut rec)?;
                let fn_id = Ntfs::next_instance(&mut rec)?;
                let data_id = Ntfs::next_instance(&mut rec)?;
                p16(&mut rec, 0x16, REC_IN_USE)?;
                let mut built = None;
                let modes: &[bool] = if resident_ok {
                    &[true, false]
                } else {
                    &[false]
                };
                for &resident in modes {
                    let snapshot = (v.lcnbm.clone(), v.lcnbm_dirty.clone(), v.allocated);
                    let (data_attr, alloc, ext) = v.build_data(bytes, resident, data_id)?;
                    let fnv = v.file_name_value(
                        parent_ref,
                        &name,
                        ns,
                        alloc,
                        bytes.len() as u64,
                        FA_ARCHIVE,
                        now,
                    );
                    let blobs = vec![
                        attr_resident(AT_SI, &[], si_id, false, &v.std_info(FA_ARCHIVE, sec, now)),
                        attr_resident(AT_FILE_NAME, &[], fn_id, true, &fnv),
                        data_attr,
                    ];
                    match v.rebuild(&rec, blobs)? {
                        Some(r) => {
                            built = Some((r, ext, fnv));
                            break;
                        }
                        None => {
                            v.lcnbm = snapshot.0;
                            v.lcnbm_dirty = snapshot.1;
                            v.allocated = snapshot.2;
                        }
                    }
                }
                let (new_rec, ext, fnv) = built.ok_or_else(|| {
                    inv("INSUFFICIENT_SPACE: the new $DATA runlist does not fit in the MFT record (volume too fragmented)")
                })?;
                v.queue_data(&ext, bytes)?;
                v.store_rec(n, new_rec);
                v.insert_entry(&mut io, &mut ix, Entry::new(n, seq, &fnv))?;
                plan.allocated_inode = u32::try_from(n).ok();
            }
        }
        FsOp::Mkdir => {
            if existing.is_some() {
                return Err(inv(format!("target '{}' already exists", plan.target_path)));
            }
            let (n, mut rec) = v.alloc_record(&mut io)?;
            let seq = g16(&rec, 0x10)?;
            let sec = Ntfs::security_id_of(&parent_rec);
            let si_id = Ntfs::next_instance(&mut rec)?;
            let fn_id = Ntfs::next_instance(&mut rec)?;
            let ir_id = Ntfs::next_instance(&mut rec)?;
            p16(&mut rec, 0x16, REC_IN_USE | REC_IS_DIR)?;
            let fnv = v.file_name_value(parent_ref, &name, ns, 0, 0, FA_DIR_INDEX, now);
            let hdr = ix.root_hdr.clone();
            let mut end = Entry { raw: vec![0u8; 16] };
            p16(&mut end.raw, 0x08, 16)?;
            p16(&mut end.raw, 0x0C, IE_LAST)?;
            let irv = root_value(&hdr, &[end], false)?;
            let blobs = vec![
                attr_resident(AT_SI, &[], si_id, false, &v.std_info(0, sec, now)),
                attr_resident(AT_FILE_NAME, &[], fn_id, true, &fnv),
                attr_resident(AT_INDEX_ROOT, &i30(), ir_id, false, &irv),
            ];
            let new_rec = v
                .rebuild(&rec, blobs)?
                .ok_or_else(|| inv("directory record does not fit an MFT record"))?;
            v.store_rec(n, new_rec);
            v.insert_entry(&mut io, &mut ix, Entry::new(n, seq, &fnv))?;
            plan.allocated_inode = u32::try_from(n).ok();
        }
        FsOp::Rm => {
            let e = existing
                .ok_or_else(|| inv(format!("target '{}' does not exist", plan.target_path)))?;
            if e.namespace() == NS_DOS {
                return Err(inv(format!(
                    "target '{}' matches only a DOS 8.3 alias; use the long file name",
                    plan.target_path
                )));
            }
            let (n, rec) = v.load_ref(&mut io, e.mref())?;
            if n < 16 {
                return Err(inv(format!(
                    "refusing to remove NTFS system file '{}'",
                    plan.target_path
                )));
            }
            v.check_target(&rec, "removal target")?;
            let is_dir = g16(&rec, 0x16)? & REC_IS_DIR != 0;
            if is_dir {
                let mut cix = v.open_index(&mut io, n)?;
                if !v.index_is_empty(&mut io, &mut cix)? {
                    return Err(inv(format!(
                        "directory '{}' is not empty",
                        plan.target_path
                    )));
                }
            }
            let attrs = parse_attrs(&rec)?;
            for a in attrs.iter().filter(|a| a.nonres) {
                let info = nr_info(&rec, a)?;
                v.free_runs(&info.runs)?;
            }
            let mut dead = rec.clone();
            let flags = g16(&dead, 0x16)? & !REC_IN_USE;
            p16(&mut dead, 0x16, flags)?;
            let mut seq = g16(&dead, 0x10)?.wrapping_add(1);
            if seq == 0 {
                seq = 1;
            }
            p16(&mut dead, 0x10, seq)?;
            v.store_rec(n, dead);
            v.mftbm_set(n, false)?;
            let mut removed = 0usize;
            for (nm, _) in names_in(&rec, parent)? {
                if v.remove_entry(&mut io, &mut ix, &nm, n)? {
                    removed += 1;
                }
            }
            if removed == 0 {
                return Err(inv(
                    "could not locate the index entry for the removal target",
                ));
            }
            plan.freed_inode = u32::try_from(n).ok();
        }
    }

    plan.dir_expanded = v.commit_index(&mut io, ix)?;
    plan.allocated_units = v.allocated;
    plan.freed_units = v.freed;
    plan.warnings.append(&mut v.warnings);
    let writes = v.flush()?;
    if apply {
        for (off, bytes) in &writes {
            io.write_at(*off, bytes)?;
        }
        io.sync()?;
        plan.applied = true;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_encoding_round_trips_through_the_reader() {
        let ext = [(100u64, 3u64), (50, 0x80), (70_000, 2)];
        let bytes = encode_runs(&ext).expect("encode");
        let decoded = runs::decode(&bytes, 0, 16).expect("decode");
        let got: Vec<(u64, u64)> = decoded
            .iter()
            .map(|r| (r.lcn.unwrap_or(0), r.length))
            .collect();
        assert_eq!(got, ext);
    }

    #[test]
    fn dos_name_detection() {
        assert!(is_dos_name("README.TXT"));
        assert!(is_dos_name("A"));
        assert!(!is_dos_name("readme.txt"));
        assert!(!is_dos_name("LONGNAME12.TXT"));
        assert!(!is_dos_name("보고서.TXT"));
    }

    #[test]
    fn name_validation_rejects_win32_illegal_names() {
        assert!(validate_name("ok name.txt").is_ok());
        assert!(validate_name("bad:name").is_err());
        assert!(validate_name("trailing.").is_err());
        assert!(validate_name(&"x".repeat(256)).is_err());
    }

    #[test]
    fn seal_and_unseal_round_trip() {
        let mut b = vec![0u8; 1024];
        b[0..4].copy_from_slice(b"FILE");
        b[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        b[6..8].copy_from_slice(&3u16.to_le_bytes());
        b[510] = 0xAB;
        b[1023] = 0xCD;
        let orig = b.clone();
        seal(&mut b).expect("seal");
        assert_ne!(b[510], 0xAB);
        unseal(&mut b, "test").expect("unseal");
        assert_eq!(b[510], 0xAB);
        assert_eq!(b[1023], 0xCD);
        assert_eq!(&b[0x40..], &orig[0x40..]);
    }
}
