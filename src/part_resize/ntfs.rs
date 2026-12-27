//! Pure-Rust offline NTFS volume resizer (grow + tail-relocating shrink).
//!
//! Implemented strictly from public NTFS on-disk format documentation (no GPL source, no external
//! crates). Refuses BitLocker (`ENCRYPTED_FILESYSTEM`), dirty volumes (`DIRTY_FILESYSTEM`),
//! fixed metadata in tail (`NTFS_FIXED_METADATA_IN_TAIL`), insufficient space
//! (`INSUFFICIENT_SPACE`), and records lacking slack space for re-encoded runlists.
//!
//! Every refusal path finishes read-only analysis before opening the target file for writing,
//! guaranteeing zero bytes written on any error.

use super::types::ResizePlan;
use crate::{
    error::{Error, Result},
    fs_ntfs::{
        Media,
        layout::{
            AT_DATA, ATTR_END, ATTR_LENGTH, ATTR_NAME_LEN, ATTR_NAME_OFFSET, ATTR_NON_RESIDENT,
            ATTR_NR_COMPRESSION_UNIT, ATTR_NR_DATA_SIZE, ATTR_NR_HEADER_LEN, ATTR_NR_HIGHEST_VCN,
            ATTR_NR_LOWEST_VCN, ATTR_NR_RUN_OFFSET, ATTR_TYPE, BPB_TOTAL_SECTORS, BootGeometry,
            FILE_RECORD_IN_USE, MAX_BITMAP_BYTES, MAX_DIR_DEPTH, MAX_MFT_RECORDS,
            MAX_RUNS_PER_ATTR, MFT_MAGIC, MFT_REC_BITMAP, MFT_REC_LOG_FILE, MFT_REC_MFT,
            MFT_REC_ROOT, MFT_REC_VOLUME, REC_BYTES_ALLOC, REC_BYTES_USED, REC_FIRST_ATTR,
            REC_FLAGS, REC_USA_COUNT, REC_USA_OFFSET, VOL_FLAG_DIRTY, decode_utf16le, is_bitlocker,
            parse_boot_sector,
        },
        mft::{MftRecord, RecordParse, apply_fixups, parse_record, reseal_fixups},
        runs::{self, DataRun},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

const MFT_REC_MIRR: u64 = 1;
const MFT_REC_BAD_CLUS: u64 = 8;
const ATTR_NR_ALLOC_SIZE: usize = 0x28;
const ATTR_NR_INIT_SIZE: usize = 0x38;
const COPY_BUF_MAX: usize = 1 << 20;

fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
}

struct SliceReader<'a> {
    file: &'a mut File,
    base: u64,
    len: u64,
}

impl Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        let end = at
            .checked_add(out.len() as u64)
            .ok_or_else(|| invalid("NTFS read offset overflow"))?;
        if end > self.len {
            return Err(invalid(format!(
                "NTFS read at {at}..{end} exceeds partition length {}",
                self.len
            )));
        }
        let abs = self
            .base
            .checked_add(at)
            .ok_or_else(|| invalid("NTFS partition offset overflow"))?;
        self.file.seek(SeekFrom::Start(abs))?;
        self.file.read_exact(out)?;
        Ok(())
    }

    fn impaired(&self) -> bool {
        false
    }
}

fn read_exact_at(file: &mut File, at: u64, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_all_at(file: &mut File, at: u64, data: &[u8]) -> Result<()> {
    file.seek(SeekFrom::Start(at))?;
    file.write_all(data)?;
    Ok(())
}

/// Encode minimal little-endian unsigned bytes for an NTFS run length.
fn minimal_unsigned(v: u64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 && raw[n - 1] == 0 {
        n -= 1;
    }
    raw[..n].to_vec()
}

/// Encode minimal little-endian two's-complement signed bytes for an NTFS LCN delta.
fn minimal_signed(v: i64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 {
        let top = raw[n - 1];
        let prev_sign = (raw[n - 2] & 0x80) != 0;
        if (top == 0x00 && !prev_sign) || (top == 0xFF && prev_sign) {
            n -= 1;
        } else {
            break;
        }
    }
    raw[..n].to_vec()
}

/// Encode NTFS `DataRun` entries into signed delta-LCN runlist bytes terminated with `0x00`.
fn encode_runs(runs: &[DataRun]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut prev_lcn = 0i64;
    for r in runs {
        if r.length == 0 {
            return Err(invalid("cannot encode zero-length NTFS data run"));
        }
        let len_bytes = minimal_unsigned(r.length);
        match r.lcn {
            None => {
                out.push(len_bytes.len() as u8);
                out.extend_from_slice(&len_bytes);
            }
            Some(lcn) => {
                let lcn_i = i64::try_from(lcn)
                    .map_err(|_| invalid("NTFS LCN exceeds signed 64-bit range"))?;
                let delta = lcn_i
                    .checked_sub(prev_lcn)
                    .ok_or_else(|| invalid("NTFS runlist delta overflow"))?;
                let off_bytes = minimal_signed(delta);
                prev_lcn = lcn_i;
                out.push(((off_bytes.len() as u8) << 4) | (len_bytes.len() as u8));
                out.extend_from_slice(&len_bytes);
                out.extend_from_slice(&off_bytes);
            }
        }
    }
    out.push(0);
    Ok(out)
}

/// Coalesce adjacent sparse or physically contiguous `DataRun` entries.
fn coalesce_runs(runs: Vec<DataRun>) -> Vec<DataRun> {
    let mut out: Vec<DataRun> = Vec::with_capacity(runs.len());
    for r in runs {
        if r.length == 0 {
            continue;
        }
        if let Some(prev) = out.last_mut() {
            let vcn_adj = prev.vcn.saturating_add(prev.length) == r.vcn;
            let same_kind = match (prev.lcn, r.lcn) {
                (None, None) => true,
                (Some(a), Some(b)) => a.saturating_add(prev.length) == b,
                _ => false,
            };
            if vcn_adj && same_kind {
                prev.length = prev.length.saturating_add(r.length);
                continue;
            }
        }
        out.push(r);
    }
    out
}

/// Parsed raw non-resident attribute located inside an unsealed MFT record buffer.
#[derive(Clone, Debug)]
struct RawNrAttr {
    offset: usize,
    attr_type: u32,
    name: String,
    lowest_vcn: u64,
    highest_vcn: u64,
    #[allow(dead_code)]
    run_off: usize,
    #[allow(dead_code)]
    comp_unit: u16,
    alloc_size: u64,
    data_size: u64,
    init_size: u64,
    runs: Vec<DataRun>,
}

/// Collect raw attributes (keeping original offsets) from an already-unsealed MFT record buffer.
fn parse_raw_nr_attrs(buf: &[u8]) -> Result<(usize, usize, Vec<RawNrAttr>)> {
    let first_attr =
        usize::from(le16(buf, REC_FIRST_ATTR).ok_or_else(|| invalid("truncated MFT first_attr"))?);
    let bytes_used = usize::try_from(
        le32(buf, REC_BYTES_USED).ok_or_else(|| invalid("truncated MFT bytes_used"))?,
    )
    .map_err(|_| invalid("MFT bytes_used overflow"))?;
    let bytes_alloc = usize::try_from(
        le32(buf, REC_BYTES_ALLOC).ok_or_else(|| invalid("truncated MFT bytes_alloc"))?,
    )
    .unwrap_or(buf.len())
    .min(buf.len());
    if first_attr > bytes_used || bytes_used > buf.len() {
        return Err(invalid("MFT record header bounds are inconsistent"));
    }
    let mut out = Vec::new();
    let mut pos = first_attr;
    while pos.saturating_add(8) <= bytes_used {
        let attr_type = le32(buf, pos + ATTR_TYPE).unwrap_or(ATTR_END);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = usize::try_from(le32(buf, pos + ATTR_LENGTH).unwrap_or(0))
            .map_err(|_| invalid("MFT attribute length overflow"))?;
        if attr_len < 16 || attr_len % 8 != 0 {
            return Err(invalid("invalid MFT attribute length"));
        }
        let attr_end = pos
            .checked_add(attr_len)
            .filter(|&e| e <= bytes_used)
            .ok_or_else(|| invalid("MFT attribute runs past bytes_used"))?;
        let attr = &buf[pos..attr_end];
        if attr[ATTR_NON_RESIDENT] != 0 {
            if attr.len() < ATTR_NR_HEADER_LEN {
                return Err(invalid("truncated non-resident NTFS attribute header"));
            }
            let name_len = usize::from(attr[ATTR_NAME_LEN]);
            let name_off = usize::from(le16(attr, ATTR_NAME_OFFSET).unwrap_or(0));
            let name = if name_len > 0 {
                let nb = name_len.saturating_mul(2);
                let end = name_off.saturating_add(nb);
                attr.get(name_off..end)
                    .map(decode_utf16le)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let lowest_vcn = le64(attr, ATTR_NR_LOWEST_VCN).unwrap_or(0);
            let highest_vcn = le64(attr, ATTR_NR_HIGHEST_VCN).unwrap_or(0);
            let run_off = usize::from(le16(attr, ATTR_NR_RUN_OFFSET).unwrap_or(0));
            let comp_unit = le16(attr, ATTR_NR_COMPRESSION_UNIT).unwrap_or(0);
            let alloc_size = le64(attr, ATTR_NR_ALLOC_SIZE).unwrap_or(0);
            let data_size = le64(attr, ATTR_NR_DATA_SIZE).unwrap_or(0);
            let init_size = le64(attr, ATTR_NR_INIT_SIZE).unwrap_or(0);
            if run_off < ATTR_NR_HEADER_LEN || run_off > attr.len() {
                return Err(invalid("invalid NTFS non-resident runlist offset"));
            }
            let decoded = runs::decode(&attr[run_off..], lowest_vcn, MAX_RUNS_PER_ATTR)?;
            out.push(RawNrAttr {
                offset: pos,
                attr_type,
                name,
                lowest_vcn,
                highest_vcn,
                run_off,
                comp_unit,
                alloc_size,
                data_size,
                init_size,
                runs: decoded,
            });
        }
        pos = attr_end;
    }
    Ok((first_attr, bytes_alloc, out))
}

#[derive(Clone, Debug)]
struct AttrPatch {
    #[allow(dead_code)]
    offset: usize,
    new_highest_vcn: Option<u64>,
    new_alloc_size: Option<u64>,
    new_data_size: Option<u64>,
    new_init_size: Option<u64>,
    new_runs: Option<Vec<DataRun>>,
}

/// Rebuild an unsealed MFT record with the requested non-resident attribute patches, verifying
/// slack bytes and resealing USA fixups.
fn rebuild_mft_record(
    rec_num: u64,
    unsealed: &[u8],
    patches: &BTreeMap<usize, AttrPatch>,
    max_lcn_exclusive: u64,
) -> Result<Vec<u8>> {
    let first_attr = usize::from(
        le16(unsealed, REC_FIRST_ATTR).ok_or_else(|| invalid("truncated MFT first_attr"))?,
    );
    let bytes_used = usize::try_from(
        le32(unsealed, REC_BYTES_USED).ok_or_else(|| invalid("truncated MFT bytes_used"))?,
    )
    .map_err(|_| invalid("MFT bytes_used overflow"))?;
    let bytes_alloc = usize::try_from(
        le32(unsealed, REC_BYTES_ALLOC).ok_or_else(|| invalid("truncated MFT bytes_alloc"))?,
    )
    .unwrap_or(unsealed.len())
    .min(unsealed.len());

    let mut out = vec![0u8; unsealed.len()];
    out[..first_attr].copy_from_slice(&unsealed[..first_attr]);
    let mut dst = first_attr;
    let mut src = first_attr;
    while src.saturating_add(8) <= bytes_used {
        let attr_type = le32(unsealed, src + ATTR_TYPE).unwrap_or(ATTR_END);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = usize::try_from(le32(unsealed, src + ATTR_LENGTH).unwrap_or(0))
            .map_err(|_| invalid("MFT attribute length overflow"))?;
        let src_end = src
            .checked_add(attr_len)
            .filter(|&e| e <= bytes_used)
            .ok_or_else(|| invalid("MFT attribute runs past bytes_used"))?;
        let attr = &unsealed[src..src_end];
        let written = if let Some(patch) = patches.get(&src) {
            let run_off = usize::from(le16(attr, ATTR_NR_RUN_OFFSET).unwrap_or(0));
            let lowest_vcn = le64(attr, ATTR_NR_LOWEST_VCN).unwrap_or(0);
            let encoded = if let Some(ref nr_runs) = patch.new_runs {
                let enc = encode_runs(nr_runs)?;
                // Verify round-trip decoding and guarantee zero tail references.
                let check = runs::decode(&enc, lowest_vcn, MAX_RUNS_PER_ATTR)?;
                if check != *nr_runs {
                    return Err(invalid(format!(
                        "internal NTFS runlist round-trip mismatch on MFT record {rec_num}"
                    )));
                }
                for r in &check {
                    if let Some(lcn) = r.lcn
                        && lcn.saturating_add(r.length) > max_lcn_exclusive
                    {
                        return Err(invalid(format!(
                            "internal NTFS tail reference left on MFT record {rec_num}"
                        )));
                    }
                }
                enc
            } else {
                attr[run_off..].to_vec()
            };
            let new_len = run_off
                .checked_add(encoded.len())
                .map(|n| n.next_multiple_of(8))
                .ok_or_else(|| invalid("NTFS attribute size overflow"))?;
            if dst.saturating_add(new_len).saturating_add(8) > bytes_alloc {
                return Err(invalid(format!(
                    "NTFS_FIXED_METADATA_IN_TAIL: MFT record {rec_num} lacks slack bytes for its re-encoded runlist"
                )));
            }
            out[dst..dst + run_off].copy_from_slice(&attr[..run_off]);
            out[dst + ATTR_LENGTH..dst + ATTR_LENGTH + 4]
                .copy_from_slice(&(new_len as u32).to_le_bytes());
            if let Some(v) = patch.new_highest_vcn {
                out[dst + ATTR_NR_HIGHEST_VCN..dst + ATTR_NR_HIGHEST_VCN + 8]
                    .copy_from_slice(&v.to_le_bytes());
            }
            if let Some(v) = patch.new_alloc_size {
                out[dst + ATTR_NR_ALLOC_SIZE..dst + ATTR_NR_ALLOC_SIZE + 8]
                    .copy_from_slice(&v.to_le_bytes());
            }
            if let Some(v) = patch.new_data_size {
                out[dst + ATTR_NR_DATA_SIZE..dst + ATTR_NR_DATA_SIZE + 8]
                    .copy_from_slice(&v.to_le_bytes());
            }
            if let Some(v) = patch.new_init_size {
                out[dst + ATTR_NR_INIT_SIZE..dst + ATTR_NR_INIT_SIZE + 8]
                    .copy_from_slice(&v.to_le_bytes());
            }
            out[dst + run_off..dst + run_off + encoded.len()].copy_from_slice(&encoded);
            new_len
        } else {
            if dst.saturating_add(attr_len).saturating_add(8) > bytes_alloc {
                return Err(invalid(format!(
                    "NTFS_FIXED_METADATA_IN_TAIL: MFT record {rec_num} lacks slack bytes after rewriting a previous attribute"
                )));
            }
            out[dst..dst + attr_len].copy_from_slice(attr);
            attr_len
        };
        dst += written;
        src = src_end;
    }
    if dst.saturating_add(8) > bytes_alloc {
        return Err(invalid(format!(
            "NTFS_FIXED_METADATA_IN_TAIL: MFT record {rec_num} lacks slack bytes for end marker"
        )));
    }
    out[dst..dst + 4].copy_from_slice(&ATTR_END.to_le_bytes());
    let new_bytes_used = dst + 8;
    out[REC_BYTES_USED..REC_BYTES_USED + 4].copy_from_slice(&(new_bytes_used as u32).to_le_bytes());
    reseal_fixups(&mut out, REC_USA_OFFSET, REC_USA_COUNT)
        .map_err(|e| invalid(format!("{e}: failed resealing MFT record {rec_num}")))?;
    Ok(out)
}

/// Map an MFT record byte span onto one or more `(partition_byte_offset, slice_start, len)` pieces.
fn mft_record_spans(
    geom: &BootGeometry,
    mft_runs: &[DataRun],
    rec_num: u64,
) -> Result<Vec<(u64, usize, usize)>> {
    let rec_size = u64::from(geom.mft_record_size);
    let byte_off = rec_num
        .checked_mul(rec_size)
        .ok_or_else(|| invalid("MFT record offset overflow"))?;
    let byte_end = byte_off
        .checked_add(rec_size)
        .ok_or_else(|| invalid("MFT record end overflow"))?;
    let cluster = u64::from(geom.cluster_bytes);
    let mut spans = Vec::new();
    let mut filled = 0u64;
    for r in mft_runs {
        let r_start = r
            .vcn
            .checked_mul(cluster)
            .ok_or_else(|| invalid("$MFT run VCN overflow"))?;
        let r_end = r_start
            .checked_add(
                r.length
                    .checked_mul(cluster)
                    .ok_or_else(|| invalid("$MFT run length overflow"))?,
            )
            .ok_or_else(|| invalid("$MFT run end overflow"))?;
        let lo = byte_off.max(r_start);
        let hi = byte_end.min(r_end);
        if lo >= hi {
            continue;
        }
        let lcn = r
            .lcn
            .ok_or_else(|| invalid("$MFT contains an unexpected sparse run"))?;
        let phys = geom
            .cluster_offset(lcn)
            .and_then(|base| base.checked_add(lo - r_start))
            .ok_or_else(|| invalid("$MFT cluster out of range"))?;
        let slice_start = usize::try_from(lo - byte_off).map_err(|_| invalid("span overflow"))?;
        let len = usize::try_from(hi - lo).map_err(|_| invalid("span length overflow"))?;
        spans.push((phys, slice_start, len));
        filled += hi - lo;
    }
    if filled != rec_size {
        return Err(invalid(format!("MFT record {rec_num} is incomplete")));
    }
    Ok(spans)
}

fn read_mft_record_raw(
    media: &mut impl Media,
    geom: &BootGeometry,
    mft_runs: &[DataRun],
    rec_num: u64,
) -> Result<Vec<u8>> {
    let spans = mft_record_spans(geom, mft_runs, rec_num)?;
    let mut out = vec![0u8; usize::try_from(geom.mft_record_size).unwrap_or(1024)];
    for (phys, slice_start, len) in spans {
        media.read(phys, &mut out[slice_start..slice_start + len])?;
    }
    Ok(out)
}

fn read_plain_runs(
    media: &mut impl Media,
    geom: &BootGeometry,
    runs: &[DataRun],
    data_size: u64,
    cap: u64,
) -> Result<Vec<u8>> {
    if data_size > cap {
        return Err(invalid(format!(
            "NTFS metadata stream of {data_size} bytes exceeds {cap}-byte bound"
        )));
    }
    let total = usize::try_from(data_size).map_err(|_| invalid("NTFS stream size overflow"))?;
    let mut out = vec![0u8; total];
    let cluster = u64::from(geom.cluster_bytes);
    for r in runs {
        let r_start = r
            .vcn
            .checked_mul(cluster)
            .ok_or_else(|| invalid("NTFS stream VCN overflow"))?;
        let r_len = r
            .length
            .checked_mul(cluster)
            .ok_or_else(|| invalid("NTFS stream length overflow"))?;
        let lo = r_start;
        let hi = r_start.saturating_add(r_len).min(data_size);
        if lo >= hi {
            continue;
        }
        let dst_off = usize::try_from(lo).map_err(|_| invalid("NTFS stream offset overflow"))?;
        let copy_len =
            usize::try_from(hi - lo).map_err(|_| invalid("NTFS stream length overflow"))?;
        if let Some(lcn) = r.lcn {
            let src = geom
                .cluster_offset(lcn)
                .ok_or_else(|| invalid("NTFS stream cluster out of range"))?;
            media.read(src, &mut out[dst_off..dst_off + copy_len])?;
        }
    }
    Ok(out)
}

fn bm_get(bytes: &[u8], lcn: u64) -> bool {
    let idx = (lcn / 8) as usize;
    let bit = (lcn % 8) as u8;
    bytes.get(idx).is_none_or(|b| (b >> bit) & 1 != 0)
}

fn bm_set(bytes: &mut [u8], lcn: u64, used: bool) {
    let idx = (lcn / 8) as usize;
    let bit = (lcn % 8) as u8;
    if let Some(slot) = bytes.get_mut(idx) {
        if used {
            *slot |= 1u8 << bit;
        } else {
            *slot &= !(1u8 << bit);
        }
    }
}

/// Sorted list of free cluster runs `(start_lcn, count)` with first-fit contiguous preference.
struct FreePool {
    runs: Vec<(u64, u64)>,
}

impl FreePool {
    fn from_sorted_clusters(clusters: &[u64]) -> Self {
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for &c in clusters {
            if let Some(last) = runs.last_mut()
                && last.0.saturating_add(last.1) == c
            {
                last.1 += 1;
                continue;
            }
            runs.push((c, 1));
        }
        Self { runs }
    }

    fn total_free(&self) -> u64 {
        self.runs.iter().map(|&(_, n)| n).sum()
    }

    /// Allocate `need` clusters, preferring a single contiguous run; returns `(start_lcn, len)` pieces.
    fn alloc(&mut self, mut need: u64) -> Result<Vec<(u64, u64)>> {
        if self.total_free() < need {
            return Err(invalid(
                "INSUFFICIENT_SPACE: not enough free head clusters to relocate tail data",
            ));
        }
        let mut out = Vec::new();
        // Fast path: exact/contiguous fit.
        if let Some(idx) = self.runs.iter().position(|&(_, len)| len >= need) {
            let start = self.runs[idx].0;
            if self.runs[idx].1 == need {
                self.runs.remove(idx);
            } else {
                self.runs[idx].0 += need;
                self.runs[idx].1 -= need;
            }
            out.push((start, need));
            return Ok(out);
        }
        // Fragmented allocation from lowest free runs.
        while need > 0 {
            let (start, len) = self.runs[0];
            let take = need.min(len);
            out.push((start, take));
            if take == len {
                self.runs.remove(0);
            } else {
                self.runs[0].0 += take;
                self.runs[0].1 -= take;
            }
            need -= take;
        }
        Ok(out)
    }
}

fn format_affected_path(
    records: &BTreeMap<u64, MftRecord>,
    rec_num: u64,
    attr_type: u32,
    attr_name: &str,
) -> (u64, String) {
    let base_id = records
        .get(&rec_num)
        .filter(|r| !r.is_base())
        .map_or(rec_num, |r| r.base_rec);
    let mut parts = Vec::new();
    let mut cur = base_id;
    let mut seen = BTreeSet::new();
    while cur != MFT_REC_ROOT && parts.len() < MAX_DIR_DEPTH && seen.insert(cur) {
        let Some(rec) = records.get(&cur) else {
            break;
        };
        let Some(fn_attr) = rec.best_name() else {
            break;
        };
        parts.push(fn_attr.name.clone());
        if fn_attr.parent_rec == cur || fn_attr.parent_rec == 0 {
            break;
        }
        cur = fn_attr.parent_rec;
    }
    parts.reverse();
    let mut path = if parts.is_empty() {
        format!("/<mft:{base_id}>")
    } else {
        format!("/{}", parts.join("/"))
    };
    if attr_type == AT_DATA && !attr_name.is_empty() {
        path.push(':');
        path.push_str(attr_name);
    } else if attr_type != AT_DATA {
        if attr_name.is_empty() {
            path.push_str(&format!(" [attr:0x{attr_type:x}]"));
        } else {
            path.push_str(&format!(" [{attr_name}]"));
        }
    }
    (base_id, path)
}

/// Complete validated plan ready to execute with zero additional checks or allocations.
struct PreparedNtfs {
    plan: ResizePlan,
    geom: BootGeometry,
    mft_runs: Vec<DataRun>,
    boot_sector_updated: Vec<u8>,
    new_total_sectors: u64,
    copies: Vec<(u64, u64, u64)>, // (src_lcn, dst_lcn, count)
    record_writes: Vec<(u64, Vec<u8>)>,
    bitmap_write: Option<(Vec<DataRun>, Vec<u8>, bool)>, // (runs, padded_bytes, relocated)
}

fn prepare_ntfs(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<PreparedNtfs> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let part_end = offset
        .checked_add(current_len)
        .ok_or_else(|| invalid("NTFS partition offset + current_len overflow"))?;
    if part_end > file_len {
        return Err(invalid(format!(
            "NTFS partition range {offset}..{part_end} exceeds file length {file_len}"
        )));
    }
    if current_len < 512 {
        return Err(invalid("NTFS partition is smaller than a single sector"));
    }

    let primary_boot = read_exact_at(&mut file, offset, 512)?;
    if is_bitlocker(&primary_boot) {
        return Err(invalid(
            "ENCRYPTED_FILESYSTEM: NTFS volume uses BitLocker encryption (-FVE-FS-) and cannot be resized",
        ));
    }
    let geom = parse_boot_sector(&primary_boot)
        .ok_or_else(|| invalid("NTFS primary boot sector is invalid or damaged"))?;
    let sector = u64::from(geom.bytes_per_sector);
    let spc = u64::from(geom.sectors_per_cluster);
    let cluster = u64::from(geom.cluster_bytes);

    let required_current = geom
        .total_sectors
        .checked_add(1)
        .and_then(|s| s.checked_mul(sector))
        .ok_or_else(|| invalid("NTFS volume size overflow"))?;
    if current_len < required_current {
        return Err(invalid(format!(
            "NTFS BPB total_sectors requires {required_current} bytes, larger than current_len {current_len}"
        )));
    }
    if target_len < 2 * sector || !target_len.is_multiple_of(sector) {
        return Err(invalid(format!(
            "target length {target_len} must be at least {} bytes and aligned to {sector}-byte sectors",
            2 * sector
        )));
    }
    let new_total_sectors = (target_len / sector) - 1;
    let new_cluster_count = new_total_sectors / spc;
    if new_cluster_count < 2 {
        return Err(invalid(
            "INSUFFICIENT_SPACE: target NTFS volume is too small to hold boot sector and metadata",
        ));
    }

    let mut media = SliceReader {
        file: &mut file,
        base: offset,
        len: current_len,
    };

    // Read $MFT record 0 and locate all MFT records.
    let mft_start_off = geom
        .cluster_offset(geom.mft_lcn)
        .ok_or_else(|| invalid("NTFS $MFT start LCN is out of bounds"))?;
    let rec_size = usize::try_from(geom.mft_record_size)
        .map_err(|_| invalid("NTFS MFT record size overflow"))?;
    let mut mft0_raw = vec![0u8; rec_size];
    media.read(mft_start_off, &mut mft0_raw)?;
    if mft0_raw.get(0..4) != Some(MFT_MAGIC.as_slice()) {
        return Err(invalid("NTFS $MFT record 0 signature is invalid"));
    }
    let mft0_parsed = match parse_record(&mft0_raw, MFT_REC_MFT) {
        RecordParse::Ok(r) => *r,
        RecordParse::FixupMismatch => {
            return Err(invalid(
                "FIXUP_MISMATCH: NTFS $MFT record 0 failed USA fixup verification",
            ));
        }
        _ => return Err(invalid("NTFS $MFT record 0 could not be parsed")),
    };
    let mft_stream = mft0_parsed
        .data_streams()
        .into_iter()
        .find(|s| s.name.is_empty() && s.non_resident)
        .ok_or_else(|| invalid("NTFS $MFT has no non-resident unnamed $DATA stream"))?;
    let mft_runs = mft_stream.runs.clone();
    let total_records = mft_stream.data_size / u64::from(geom.mft_record_size);
    if total_records > MAX_MFT_RECORDS {
        return Err(invalid(format!(
            "NTFS $MFT has {total_records} records, exceeding safety bound {MAX_MFT_RECORDS}"
        )));
    }

    // Read every MFT record (keeping unsealed buffers for in-use records).
    let mut parsed_records: BTreeMap<u64, MftRecord> = BTreeMap::new();
    let mut unsealed_in_use: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut raw_attrs_in_use: BTreeMap<u64, Vec<RawNrAttr>> = BTreeMap::new();
    let mut deleted_tail_warning = false;

    for idx in 0..total_records {
        let raw = read_mft_record_raw(&mut media, &geom, &mft_runs, idx)?;
        match parse_record(&raw, idx) {
            RecordParse::Empty => {}
            RecordParse::Ok(rec) => {
                if rec.in_use() {
                    let mut unsealed = raw;
                    apply_fixups(&mut unsealed, REC_USA_OFFSET, REC_USA_COUNT)
                        .map_err(|e| invalid(format!("{e}: MFT record {idx}")))?;
                    let (_, _, nr_attrs) = parse_raw_nr_attrs(&unsealed)?;
                    // Validate every cluster referenced by in-use records is inside old volume.
                    for attr in &nr_attrs {
                        for r in &attr.runs {
                            if let Some(lcn) = r.lcn
                                && lcn.saturating_add(r.length) > geom.total_clusters
                            {
                                return Err(invalid(format!(
                                    "MFT record {idx} references cluster past current volume end"
                                )));
                            }
                        }
                    }
                    unsealed_in_use.insert(idx, unsealed);
                    raw_attrs_in_use.insert(idx, nr_attrs);
                } else if target_len < current_len {
                    // Check if a deleted record points into tail (warn honestly).
                    let mut unsealed = raw;
                    if apply_fixups(&mut unsealed, REC_USA_OFFSET, REC_USA_COUNT).is_ok()
                        && let Ok((_, _, nr_attrs)) = parse_raw_nr_attrs(&unsealed)
                        && nr_attrs.iter().any(|a| {
                            a.runs
                                .iter()
                                .any(|r| r.lcn.is_some_and(|l| l + r.length > new_cluster_count))
                        })
                    {
                        deleted_tail_warning = true;
                    }
                }
                parsed_records.insert(idx, *rec);
            }
            RecordParse::FixupMismatch | RecordParse::BadSignature | RecordParse::Invalid => {
                if idx < 16 {
                    return Err(invalid(format!(
                        "FIXUP_MISMATCH: NTFS system MFT record {idx} failed validation"
                    )));
                }
                let flags = le16(&raw, REC_FLAGS).unwrap_or(0);
                if flags & FILE_RECORD_IN_USE != 0 {
                    return Err(invalid(format!(
                        "FIXUP_MISMATCH: in-use NTFS MFT record {idx} failed validation"
                    )));
                }
            }
        }
    }

    // Check $Volume dirty flag (record 3).
    if let Some(vol_rec) = parsed_records.get(&MFT_REC_VOLUME)
        && let Some(vi) = vol_rec.volume_info
        && vi.flags & VOL_FLAG_DIRTY != 0
    {
        return Err(invalid(
            "DIRTY_FILESYSTEM: NTFS $Volume dirty flag (0x0001) is set; run chkdsk before resizing",
        ));
    }

    // Locate and read $Bitmap (record 6) unnamed $DATA.
    let bm_attr = raw_attrs_in_use
        .get(&MFT_REC_BITMAP)
        .and_then(|list| {
            list.iter()
                .find(|a| a.attr_type == AT_DATA && a.name.is_empty())
        })
        .cloned()
        .ok_or_else(|| invalid("NTFS $Bitmap (record 6) has no non-resident unnamed $DATA"))?;
    let old_bm_bytes_needed = geom.total_clusters.div_ceil(8);
    let old_bm_read_len = bm_attr.data_size.max(old_bm_bytes_needed);
    let old_bm = read_plain_runs(
        &mut media,
        &geom,
        &bm_attr.runs,
        old_bm_read_len,
        MAX_BITMAP_BYTES,
    )?;

    // Compute fixed metadata ceiling and total allocated cluster count for `min_bytes`.
    let mut fixed_end_cluster = geom
        .mft_lcn
        .saturating_add(1)
        .max(geom.mft_mirr_lcn.saturating_add(1))
        .max(1);
    for sys_rec in [MFT_REC_MFT, MFT_REC_MIRR, MFT_REC_LOG_FILE] {
        if let Some(attrs) = raw_attrs_in_use.get(&sys_rec) {
            for attr in attrs {
                for r in &attr.runs {
                    if let Some(lcn) = r.lcn {
                        fixed_end_cluster = fixed_end_cluster.max(lcn.saturating_add(r.length));
                    }
                }
            }
        }
    }
    if let Some(attrs) = raw_attrs_in_use.get(&MFT_REC_BAD_CLUS) {
        for attr in attrs {
            for r in &attr.runs {
                if let Some(lcn) = r.lcn {
                    fixed_end_cluster = fixed_end_cluster.max(lcn.saturating_add(r.length));
                }
            }
        }
    }

    let mut all_claimed_clusters: BTreeSet<u64> = BTreeSet::new();
    all_claimed_clusters.insert(0);
    let mut in_use_excl_bm: BTreeSet<u64> = BTreeSet::new();
    in_use_excl_bm.insert(0);
    in_use_excl_bm.insert(geom.mft_lcn);
    in_use_excl_bm.insert(geom.mft_mirr_lcn);

    for (&rec_num, attrs) in &raw_attrs_in_use {
        for attr in attrs {
            let is_main_bm =
                rec_num == MFT_REC_BITMAP && attr.attr_type == AT_DATA && attr.name.is_empty();
            for r in &attr.runs {
                if let Some(lcn) = r.lcn {
                    for c in lcn..lcn.saturating_add(r.length) {
                        all_claimed_clusters.insert(c);
                        if !is_main_bm {
                            in_use_excl_bm.insert(c);
                        }
                    }
                }
            }
        }
    }
    let mut used_count_bm = 0u64;
    for c in 0..geom.total_clusters {
        if bm_get(&old_bm, c) {
            used_count_bm += 1;
        }
    }
    let min_data_clusters = fixed_end_cluster
        .max(used_count_bm)
        .max(all_claimed_clusters.len() as u64);
    let min_bytes = min_data_clusters.saturating_add(1).saturating_mul(cluster);

    let mut boot_sector_updated = primary_boot.clone();
    boot_sector_updated[BPB_TOTAL_SECTORS..BPB_TOTAL_SECTORS + 8]
        .copy_from_slice(&new_total_sectors.to_le_bytes());

    let mut warnings = Vec::new();
    if deleted_tail_warning {
        warnings.push(
            "DELETED_FILES_IN_TAIL: one or more deleted MFT records referenced tail clusters that will be reclaimed."
                .into(),
        );
    }

    if new_total_sectors == geom.total_sectors && target_len == current_len {
        return Ok(PreparedNtfs {
            plan: ResizePlan {
                filesystem: "ntfs",
                direction: "noop",
                current_bytes: current_len,
                target_bytes: target_len,
                min_bytes,
                max_bytes: None,
                unit_bytes: cluster,
                relocated_units: 0,
                relocated_inodes: 0,
                affected_files: Vec::new(),
                warnings,
            },
            geom,
            mft_runs,
            boot_sector_updated,
            new_total_sectors,
            copies: Vec::new(),
            record_writes: Vec::new(),
            bitmap_write: None,
        });
    }

    if target_len > current_len {
        // GROW path.
        let new_bm_bytes_len = new_cluster_count.div_ceil(8);
        if new_bm_bytes_len > MAX_BITMAP_BYTES {
            return Err(invalid(format!(
                "NTFS grown $Bitmap of {new_bm_bytes_len} bytes exceeds safety bound"
            )));
        }
        let existing_bm_clusters: u64 = bm_attr.runs.iter().map(|r| r.length).sum();
        let needed_bm_clusters = new_bm_bytes_len.div_ceil(cluster).max(1);
        let new_bm_len_usize =
            usize::try_from(new_bm_bytes_len).map_err(|_| invalid("NTFS bitmap size overflow"))?;
        let padded_len = usize::try_from(needed_bm_clusters.saturating_mul(cluster))
            .map_err(|_| invalid("NTFS bitmap buffer overflow"))?;
        let mut new_bm = vec![0u8; padded_len];
        let copy_bytes = old_bm.len().min(new_bm_len_usize);
        new_bm[..copy_bytes].copy_from_slice(&old_bm[..copy_bytes]);
        // Ensure all newly added clusters (old_total_clusters..new_cluster_count) start free (0).
        for c in geom.total_clusters..new_cluster_count {
            bm_set(&mut new_bm, c, false);
        }

        let mut new_bm_runs = bm_attr.runs.clone();
        if needed_bm_clusters > existing_bm_clusters {
            let extra = needed_bm_clusters - existing_bm_clusters;
            let mut candidates = Vec::new();
            for c in geom.total_clusters..new_cluster_count {
                candidates.push(c);
            }
            for c in 1..geom.total_clusters {
                if !bm_get(&old_bm, c) && !all_claimed_clusters.contains(&c) {
                    candidates.push(c);
                }
            }
            let mut pool = FreePool::from_sorted_clusters(&candidates);
            let allocs = pool.alloc(extra)?;
            let mut next_vcn = existing_bm_clusters;
            for (start, len) in allocs {
                for c in start..start + len {
                    bm_set(&mut new_bm, c, true);
                }
                new_bm_runs.push(DataRun {
                    vcn: next_vcn,
                    length: len,
                    lcn: Some(start),
                });
                next_vcn += len;
            }
            new_bm_runs = coalesce_runs(new_bm_runs);
        } else {
            // Keep existing allocation size if $Bitmap already had spare clusters.
            new_bm.resize(
                usize::try_from(existing_bm_clusters.saturating_mul(cluster))
                    .map_err(|_| invalid("NTFS bitmap buffer overflow"))?,
                0,
            );
        }
        let final_bm_clusters: u64 = new_bm_runs.iter().map(|r| r.length).sum();
        let mut bm_patches = BTreeMap::new();
        bm_patches.insert(
            bm_attr.offset,
            AttrPatch {
                offset: bm_attr.offset,
                new_highest_vcn: Some(final_bm_clusters.saturating_sub(1)),
                new_alloc_size: Some(final_bm_clusters.saturating_mul(cluster)),
                new_data_size: Some(new_bm_bytes_len),
                new_init_size: Some(new_bm_bytes_len),
                new_runs: (new_bm_runs != bm_attr.runs).then_some(new_bm_runs.clone()),
            },
        );
        let bm_unsealed = unsealed_in_use
            .get(&MFT_REC_BITMAP)
            .ok_or_else(|| invalid("missing unsealed $Bitmap MFT record"))?;
        let new_bm_rec =
            rebuild_mft_record(MFT_REC_BITMAP, bm_unsealed, &bm_patches, new_cluster_count)?;
        let relocated = new_bm_runs != bm_attr.runs;
        return Ok(PreparedNtfs {
            plan: ResizePlan {
                filesystem: "ntfs",
                direction: "grow",
                current_bytes: current_len,
                target_bytes: target_len,
                min_bytes,
                max_bytes: None,
                unit_bytes: cluster,
                relocated_units: 0,
                relocated_inodes: 0,
                affected_files: Vec::new(),
                warnings,
            },
            geom,
            mft_runs,
            boot_sector_updated,
            new_total_sectors,
            copies: Vec::new(),
            record_writes: vec![(MFT_REC_BITMAP, new_bm_rec)],
            bitmap_write: Some((new_bm_runs, new_bm, relocated)),
        });
    }

    // SHRINK path: check fixed metadata first so NTFS_FIXED_METADATA_IN_TAIL fires accurately.
    if fixed_end_cluster > new_cluster_count {
        let offender = if geom.mft_lcn >= new_cluster_count {
            "$MFT"
        } else if geom.mft_mirr_lcn >= new_cluster_count {
            "$MFTMirr"
        } else {
            "$MFT/$MFTMirr/$LogFile/$BadClus"
        };
        return Err(invalid(format!(
            "NTFS_FIXED_METADATA_IN_TAIL: fixed metadata ({offender}) occupies clusters up to {}, which is >= new cluster count {new_cluster_count}",
            fixed_end_cluster - 1
        )));
    }

    // Determine $Bitmap target size and which of its existing head clusters remain reserved.
    let new_bm_bytes_len = new_cluster_count.div_ceil(8);
    let new_bm_clusters = new_bm_bytes_len.div_ceil(cluster).max(1);
    let mut bm_kept_head_clusters = Vec::new();
    let mut bm_had_tail = false;
    for r in &bm_attr.runs {
        if let Some(lcn) = r.lcn {
            for c in lcn..lcn + r.length {
                if c >= new_cluster_count {
                    bm_had_tail = true;
                } else if (bm_kept_head_clusters.len() as u64) < new_bm_clusters {
                    bm_kept_head_clusters.push(c);
                }
            }
        }
    }
    let bm_kept_set: BTreeSet<u64> = bm_kept_head_clusters.iter().copied().collect();
    let bm_extra_needed = new_bm_clusters.saturating_sub(bm_kept_head_clusters.len() as u64);

    // Build free head pool: clusters in 1..new_cluster_count free in $Bitmap and unclaimed.
    let mut free_head_clusters = Vec::new();
    for c in 1..new_cluster_count {
        if !bm_get(&old_bm, c) && !in_use_excl_bm.contains(&c) && !bm_kept_set.contains(&c) {
            free_head_clusters.push(c);
        }
    }
    let mut free_pool = FreePool::from_sorted_clusters(&free_head_clusters);

    // Count how many user tail clusters must relocate.
    let mut user_tail_units = 0u64;
    for (&rec_num, attrs) in &raw_attrs_in_use {
        for attr in attrs {
            if rec_num == MFT_REC_BITMAP && attr.attr_type == AT_DATA && attr.name.is_empty() {
                continue;
            }
            for r in &attr.runs {
                if let Some(lcn) = r.lcn {
                    let end = lcn + r.length;
                    if end > new_cluster_count {
                        let start = lcn.max(new_cluster_count);
                        user_tail_units += end - start;
                    }
                }
            }
        }
    }
    let total_needed = user_tail_units.saturating_add(bm_extra_needed);
    if free_pool.total_free() < total_needed {
        return Err(invalid(format!(
            "INSUFFICIENT_SPACE: need {total_needed} free head clusters to relocate tail data, only {} available below cluster {new_cluster_count}",
            free_pool.total_free()
        )));
    }

    // Warn about orphaned tail bits set in $Bitmap that belong to no in-use MFT record.
    let mut orphan_tail_bits = 0u64;
    for c in new_cluster_count..geom.total_clusters {
        if bm_get(&old_bm, c) && !all_claimed_clusters.contains(&c) {
            orphan_tail_bits += 1;
        }
    }
    if orphan_tail_bits > 0 {
        warnings.push(format!(
            "ORPHAN_BITMAP_BITS: {orphan_tail_bits} tail cluster(s) were marked used in $Bitmap without an owning in-use MFT record and will be cleared."
        ));
    }

    // Relocate all affected user/directory/ADS non-resident attributes.
    let mut copies: Vec<(u64, u64, u64)> = Vec::new();
    let mut new_allocated_head: Vec<u64> = Vec::new();
    let mut record_writes: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut affected_base_ids: BTreeSet<u64> = BTreeSet::new();
    let mut affected_files_set: BTreeSet<String> = BTreeSet::new();
    let mut relocated_units = 0u64;

    let mut bm_patches: BTreeMap<usize, AttrPatch> = BTreeMap::new();

    for (&rec_num, attrs) in &raw_attrs_in_use {
        let mut patches: BTreeMap<usize, AttrPatch> = BTreeMap::new();
        for attr in attrs {
            if rec_num == MFT_REC_BITMAP && attr.attr_type == AT_DATA && attr.name.is_empty() {
                continue;
            }
            let touches_tail = attr
                .runs
                .iter()
                .any(|r| r.lcn.is_some_and(|l| l + r.length > new_cluster_count));
            if !touches_tail {
                continue;
            }
            let mut next_runs = Vec::with_capacity(attr.runs.len());
            let mut cur_vcn = attr.lowest_vcn;
            for r in &attr.runs {
                match r.lcn {
                    None => {
                        next_runs.push(DataRun {
                            vcn: cur_vcn,
                            length: r.length,
                            lcn: None,
                        });
                        cur_vcn += r.length;
                    }
                    Some(lcn) => {
                        let end = lcn + r.length;
                        if end <= new_cluster_count {
                            next_runs.push(DataRun {
                                vcn: cur_vcn,
                                length: r.length,
                                lcn: Some(lcn),
                            });
                            cur_vcn += r.length;
                        } else {
                            // Keep any head prefix in place.
                            let mut src_cursor = lcn;
                            if lcn < new_cluster_count {
                                let keep = new_cluster_count - lcn;
                                next_runs.push(DataRun {
                                    vcn: cur_vcn,
                                    length: keep,
                                    lcn: Some(lcn),
                                });
                                cur_vcn += keep;
                                src_cursor = new_cluster_count;
                            }
                            let move_len = end - src_cursor;
                            let allocs = free_pool.alloc(move_len)?;
                            for (dst_start, take) in allocs {
                                copies.push((src_cursor, dst_start, take));
                                for c in dst_start..dst_start + take {
                                    new_allocated_head.push(c);
                                }
                                next_runs.push(DataRun {
                                    vcn: cur_vcn,
                                    length: take,
                                    lcn: Some(dst_start),
                                });
                                cur_vcn += take;
                                src_cursor += take;
                                relocated_units += take;
                            }
                        }
                    }
                }
            }
            let coalesced = coalesce_runs(next_runs);
            let (base_id, label) =
                format_affected_path(&parsed_records, rec_num, attr.attr_type, &attr.name);
            affected_base_ids.insert(base_id);
            affected_files_set.insert(label);
            let patch = AttrPatch {
                offset: attr.offset,
                new_highest_vcn: Some(attr.highest_vcn),
                new_alloc_size: Some(attr.alloc_size),
                new_data_size: Some(attr.data_size),
                new_init_size: Some(attr.init_size),
                new_runs: Some(coalesced),
            };
            if rec_num == MFT_REC_BITMAP {
                bm_patches.insert(attr.offset, patch);
            } else {
                patches.insert(attr.offset, patch);
            }
        }
        if !patches.is_empty() {
            let unsealed = unsealed_in_use
                .get(&rec_num)
                .ok_or_else(|| invalid(format!("missing unsealed MFT record {rec_num}")))?;
            let rebuilt = rebuild_mft_record(rec_num, unsealed, &patches, new_cluster_count)?;
            record_writes.push((rec_num, rebuilt));
        }
    }

    // Build final $Bitmap clusters and bytes.
    let mut final_bm_runs = Vec::new();
    let mut bm_vcn = 0u64;
    let mut new_bm_clusters_list = bm_kept_head_clusters.clone();
    if bm_extra_needed > 0 {
        let allocs = free_pool.alloc(bm_extra_needed)?;
        for (start, len) in allocs {
            for c in start..start + len {
                new_bm_clusters_list.push(c);
                new_allocated_head.push(c);
            }
            relocated_units += len;
        }
        affected_base_ids.insert(MFT_REC_BITMAP);
        affected_files_set.insert("/$Bitmap".into());
    } else if bm_had_tail {
        affected_base_ids.insert(MFT_REC_BITMAP);
        affected_files_set.insert("/$Bitmap".into());
    }
    for &c in &new_bm_clusters_list {
        final_bm_runs.push(DataRun {
            vcn: bm_vcn,
            length: 1,
            lcn: Some(c),
        });
        bm_vcn += 1;
    }
    final_bm_runs = coalesce_runs(final_bm_runs);
    let bm_relocated = final_bm_runs != bm_attr.runs && (bm_had_tail || bm_extra_needed > 0);

    let bm_padded_len = usize::try_from(new_bm_clusters.saturating_mul(cluster))
        .map_err(|_| invalid("NTFS bitmap buffer overflow"))?;
    let bm_used_bytes_usize =
        usize::try_from(new_bm_bytes_len).map_err(|_| invalid("NTFS bitmap size overflow"))?;
    let mut new_bm = vec![0u8; bm_padded_len];
    let copy_len = old_bm.len().min(bm_used_bytes_usize);
    new_bm[..copy_len].copy_from_slice(&old_bm[..copy_len]);
    // Clear any unused bits past new_cluster_count in the final byte of $Bitmap.
    let rem_bits = new_cluster_count % 8;
    if rem_bits != 0 && bm_used_bytes_usize > 0 {
        let mask = (1u8 << rem_bits) - 1;
        new_bm[bm_used_bytes_usize - 1] &= mask;
    }
    // Clear trimmed excess head clusters of old $Bitmap.
    for r in &bm_attr.runs {
        if let Some(lcn) = r.lcn {
            for c in lcn..lcn + r.length {
                if c < new_cluster_count && !bm_kept_set.contains(&c) {
                    bm_set(&mut new_bm, c, false);
                }
            }
        }
    }
    // Mark all relocation destination clusters allocated.
    for c in new_allocated_head {
        bm_set(&mut new_bm, c, true);
    }

    bm_patches.insert(
        bm_attr.offset,
        AttrPatch {
            offset: bm_attr.offset,
            new_highest_vcn: Some(new_bm_clusters.saturating_sub(1)),
            new_alloc_size: Some(new_bm_clusters.saturating_mul(cluster)),
            new_data_size: Some(new_bm_bytes_len),
            new_init_size: Some(new_bm_bytes_len),
            new_runs: (final_bm_runs != bm_attr.runs).then_some(final_bm_runs.clone()),
        },
    );
    let bm_unsealed = unsealed_in_use
        .get(&MFT_REC_BITMAP)
        .ok_or_else(|| invalid("missing unsealed $Bitmap MFT record"))?;
    let rebuilt_bm_rec =
        rebuild_mft_record(MFT_REC_BITMAP, bm_unsealed, &bm_patches, new_cluster_count)?;
    record_writes.push((MFT_REC_BITMAP, rebuilt_bm_rec));

    Ok(PreparedNtfs {
        plan: ResizePlan {
            filesystem: "ntfs",
            direction: "shrink",
            current_bytes: current_len,
            target_bytes: target_len,
            min_bytes,
            max_bytes: None,
            unit_bytes: cluster,
            relocated_units,
            relocated_inodes: affected_base_ids.len() as u64,
            affected_files: affected_files_set.into_iter().collect(),
            warnings,
        },
        geom,
        mft_runs,
        boot_sector_updated,
        new_total_sectors,
        copies,
        record_writes,
        bitmap_write: Some((final_bm_runs, new_bm, bm_relocated)),
    })
}

fn write_bitmap_payload(
    file: &mut File,
    offset: u64,
    geom: &BootGeometry,
    runs: &[DataRun],
    bytes: &[u8],
) -> Result<()> {
    let cluster = u64::from(geom.cluster_bytes);
    let mut pos = 0usize;
    for r in runs {
        let len = usize::try_from(r.length.saturating_mul(cluster))
            .map_err(|_| invalid("NTFS bitmap run size overflow"))?;
        let lcn = r
            .lcn
            .ok_or_else(|| invalid("NTFS $Bitmap contains unexpected sparse run"))?;
        let dst = offset
            .checked_add(lcn.saturating_mul(cluster))
            .ok_or_else(|| invalid("NTFS bitmap write offset overflow"))?;
        let end = (pos + len).min(bytes.len());
        if pos < end {
            write_all_at(file, dst, &bytes[pos..end])?;
        }
        pos += len;
    }
    Ok(())
}

/// Inspect an NTFS volume and return a resize plan without modifying a single byte.
pub(crate) fn plan_ntfs(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    Ok(prepare_ntfs(path, offset, current_len, target_len)?.plan)
}

/// Resize an NTFS volume offline (grow or tail-relocating shrink), writing zero bytes on refusal.
pub(crate) fn apply_ntfs(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let prep = prepare_ntfs(path, offset, current_len, target_len)?;
    if prep.plan.direction == "noop" {
        return Ok(prep.plan);
    }

    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let meta = file.metadata()?;
    let file_len = meta.len();
    let target_end = offset
        .checked_add(target_len)
        .ok_or_else(|| invalid("NTFS target end offset overflow"))?;
    if prep.plan.direction == "grow" && file_len < target_end {
        if meta.is_file() && (offset == 0 || file_len == offset.saturating_add(current_len)) {
            file.set_len(target_end)?;
        } else {
            return Err(invalid(format!(
                "NTFS grow target end {target_end} extends past backing file length {file_len}"
            )));
        }
    }

    let cluster = u64::from(prep.geom.cluster_bytes);
    let sector = u64::from(prep.geom.bytes_per_sector);

    // 1. Copy relocated tail clusters into free head destinations (disjoint ranges).
    if !prep.copies.is_empty() {
        let mut buf = vec![0u8; (COPY_BUF_MAX / cluster as usize).max(1) * cluster as usize];
        for &(src_lcn, dst_lcn, count) in &prep.copies {
            let total_bytes = count.saturating_mul(cluster);
            let mut done = 0u64;
            while done < total_bytes {
                let take = (total_bytes - done).min(buf.len() as u64) as usize;
                let src_off = offset
                    .checked_add(src_lcn.saturating_mul(cluster))
                    .and_then(|b| b.checked_add(done))
                    .ok_or_else(|| invalid("NTFS copy src offset overflow"))?;
                let dst_off = offset
                    .checked_add(dst_lcn.saturating_mul(cluster))
                    .and_then(|b| b.checked_add(done))
                    .ok_or_else(|| invalid("NTFS copy dst offset overflow"))?;
                file.seek(SeekFrom::Start(src_off))?;
                file.read_exact(&mut buf[..take])?;
                file.seek(SeekFrom::Start(dst_off))?;
                file.write_all(&buf[..take])?;
                done += take as u64;
            }
        }
        file.sync_all()?;
    }

    // 2. If $Bitmap grew or relocated into newly allocated head clusters, write payload before updating MFT.
    if let Some((ref bm_runs, ref bm_bytes, relocated)) = prep.bitmap_write
        && relocated
    {
        write_bitmap_payload(&mut file, offset, &prep.geom, bm_runs, bm_bytes)?;
        file.sync_all()?;
    }

    // 3. Write updated MFT records (with resealed USA fixups).
    if !prep.record_writes.is_empty() {
        for (rec_num, rec_bytes) in &prep.record_writes {
            let spans = mft_record_spans(&prep.geom, &prep.mft_runs, *rec_num)?;
            for (rel_phys, slice_start, len) in spans {
                let abs = offset
                    .checked_add(rel_phys)
                    .ok_or_else(|| invalid("NTFS MFT write offset overflow"))?;
                write_all_at(&mut file, abs, &rec_bytes[slice_start..slice_start + len])?;
            }
        }
        file.sync_all()?;
    }

    // 4. Write in-place updated $Bitmap payload (when $Bitmap stayed on existing head clusters).
    if let Some((ref bm_runs, ref bm_bytes, relocated)) = prep.bitmap_write
        && !relocated
    {
        write_bitmap_payload(&mut file, offset, &prep.geom, bm_runs, bm_bytes)?;
        file.sync_all()?;
    }

    // 5. Update Primary Boot Sector and write Backup Boot Sector at the new last sector.
    let backup_off = offset
        .checked_add(prep.new_total_sectors.saturating_mul(sector))
        .ok_or_else(|| invalid("NTFS backup boot sector offset overflow"))?;
    write_all_at(&mut file, offset, &prep.boot_sector_updated)?;
    write_all_at(&mut file, backup_off, &prep.boot_sector_updated)?;
    file.sync_all()?;

    Ok(prep.plan)
}
