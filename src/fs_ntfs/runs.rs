//! NTFS non-resident data runlist decoder (signed delta LCN, sparse runs, strict bounds).

use super::invalid;
use crate::error::Result;
use crate::fs_ext::Run;

/// One contiguous extent in an NTFS non-resident attribute's runlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DataRun {
    /// Starting Virtual Cluster Number (logical cluster index within the attribute).
    pub vcn: u64,
    /// Number of clusters in this run (always >= 1).
    pub length: u64,
    /// Starting Logical Cluster Number on disk, or `None` for a sparse (zero-filled) run.
    pub lcn: Option<u64>,
}

/// Decode an NTFS runlist byte slice starting at `base_vcn`.
///
/// Rejects malformed length/offset widths, zero-length runs, negative LCNs, integer overflow,
/// and runlists exceeding `max_runs`. Note that cluster numbers are not clipped to volume size
/// here so callers can detect and report `RUN_PAST_VOLUME_END` explicitly.
pub(crate) fn decode(bytes: &[u8], base_vcn: u64, max_runs: usize) -> Result<Vec<DataRun>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut vcn = base_vcn;
    let mut prev_lcn = 0i64;
    while let Some(&header) = bytes.get(pos) {
        if header == 0 {
            break;
        }
        if out.len() >= max_runs {
            return Err(invalid(format!(
                "NTFS data runlist exceeds the {max_runs}-run bound"
            )));
        }
        let len_size = usize::from(header & 0x0F);
        let off_size = usize::from(header >> 4);
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(invalid(format!(
                "invalid NTFS data run header byte 0x{header:02x}"
            )));
        }
        pos = pos
            .checked_add(1)
            .ok_or_else(|| invalid("NTFS runlist offset overflow"))?;
        let len_end = pos
            .checked_add(len_size)
            .ok_or_else(|| invalid("NTFS runlist length overflow"))?;
        let len_bytes = bytes
            .get(pos..len_end)
            .ok_or_else(|| invalid("truncated NTFS data run length"))?;
        let mut length = 0u64;
        for (i, &b) in len_bytes.iter().enumerate() {
            length |= u64::from(b) << (i * 8);
        }
        if length == 0 {
            return Err(invalid("zero-length NTFS data run"));
        }
        pos = len_end;

        let lcn = if off_size == 0 {
            // Sparse run: does not modify running LCN baseline.
            None
        } else {
            let off_end = pos
                .checked_add(off_size)
                .ok_or_else(|| invalid("NTFS runlist delta overflow"))?;
            let off_bytes = bytes
                .get(pos..off_end)
                .ok_or_else(|| invalid("truncated NTFS data run offset"))?;
            let mut raw = 0u64;
            for (i, &b) in off_bytes.iter().enumerate() {
                raw |= u64::from(b) << (i * 8);
            }
            pos = off_end;
            let sign_bit = 1u64 << (off_size * 8 - 1);
            let delta: i64 = if raw & sign_bit != 0 {
                let sign_mask = if off_size == 8 {
                    0u64
                } else {
                    !0u64 << (off_size * 8)
                };
                (raw | sign_mask) as i64
            } else {
                raw as i64
            };
            let next = prev_lcn
                .checked_add(delta)
                .ok_or_else(|| invalid("NTFS data run LCN overflow"))?;
            if next < 0 {
                return Err(invalid("NTFS data run resolves to a negative LCN"));
            }
            prev_lcn = next;
            Some(next as u64)
        };

        out.push(DataRun { vcn, length, lcn });
        vcn = vcn
            .checked_add(length)
            .ok_or_else(|| invalid("NTFS data run VCN overflow"))?;
    }
    Ok(out)
}

/// Convert NTFS `DataRun` entries into the shared `fs_ext::Run` list used by manifests and TUI.
///
/// Sparse runs become `unwritten: true` with `physical: 0`. Runs whose cluster count does not
/// fit in `u32` are split cleanly into `u32`-sized pieces (capped to avoid hostile run lengths).
pub(crate) fn to_ext_runs(runs: &[DataRun]) -> Vec<Run> {
    const MAX_PIECES_PER_RUN: usize = 1024;
    let mut out = Vec::new();
    for r in runs {
        let mut logical = r.vcn;
        let mut physical = r.lcn.unwrap_or(0);
        let mut remaining = r.length;
        let unwritten = r.lcn.is_none();
        let mut pieces = 0usize;
        while remaining > 0 && pieces < MAX_PIECES_PER_RUN {
            let chunk = remaining.min(u64::from(u32::MAX)) as u32;
            out.push(Run {
                logical,
                physical,
                length: u64::from(chunk),
                unwritten,
            });
            logical = logical.saturating_add(u64::from(chunk));
            if !unwritten {
                physical = physical.saturating_add(u64::from(chunk));
            }
            remaining -= u64::from(chunk);
            pieces += 1;
        }
    }
    out
}

/// Split a sorted runlist into compression-unit slices of `unit_clusters` VCNs each,
/// stopping at `max_vcn` so a hostile run length cannot loop forever or exhaust memory.
///
/// Each returned element is `(unit_start_vcn, slices_inside_unit)`.
pub(crate) fn slice_by_unit(
    runs: &[DataRun],
    unit_clusters: u64,
    max_vcn: u64,
) -> Vec<(u64, Vec<DataRun>)> {
    if unit_clusters == 0 || runs.is_empty() || max_vcn == 0 {
        return Vec::new();
    }
    let mut units: Vec<(u64, Vec<DataRun>)> = Vec::new();
    for &run in runs {
        if run.vcn >= max_vcn {
            break;
        }
        let mut vcn = run.vcn;
        let mut rem = run.length.min(max_vcn - run.vcn);
        let mut lcn = run.lcn;
        while rem > 0 {
            let unit_start = (vcn / unit_clusters) * unit_clusters;
            let room = unit_clusters - (vcn - unit_start);
            let take = rem.min(room);
            let part = DataRun {
                vcn,
                length: take,
                lcn,
            };
            match units.last_mut() {
                Some((start, list)) if *start == unit_start => list.push(part),
                _ => units.push((unit_start, vec![part])),
            }
            vcn = vcn.saturating_add(take);
            if let Some(c) = lcn.as_mut() {
                *c = c.saturating_add(take);
            }
            rem -= take;
        }
    }
    units
}
