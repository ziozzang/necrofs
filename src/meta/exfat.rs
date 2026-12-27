//! exFAT volume metadata inspection and safe mount-free editing.
//!
//! Strictly follows the public Microsoft exFAT Specification:
//! - Main boot region: sectors `0..11`, checksum repeated across sector `11`.
//! - Backup boot region: sectors `12..23`, checksum repeated across sector `23`.
//! - `VolumeSerialNumber` at `0x64` (`u32` LE); `VolumeFlags` at `0x6A` (`u16` LE, bit 1 = dirty).
//! - Root directory `0x83` Volume Label entry (UTF-16LE, up to 11 code units).

use super::{EditPlan, FieldEdit, FsMetaInfo, Patch, format_serial32, parse_hex_u32, random_u32};

type ExfatLabelScan = (Option<(u64, [u8; 32])>, Option<u64>, Option<u64>);
use crate::error::{Error, Result};
use crate::fs_fat::{Kind, boot, layout::*};
use std::collections::BTreeSet;

const EXFAT_DIRTY_BIT: u16 = 0x0002;
const EX_LABEL_DELETED: u8 = 0x03;
const EX_MAX_LABEL_UNITS: usize = 11;

fn boot_checksum(region: &[u8], bps: usize) -> u32 {
    let mut sum = 0u32;
    let end = bps.saturating_mul(EXFAT_CHECKSUMMED_SECTORS as usize);
    for (i, &b) in region.iter().take(end).enumerate() {
        if i == EXFAT_VOLUME_FLAGS || i == EXFAT_VOLUME_FLAGS + 1 || i == EXFAT_PERCENT_IN_USE {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

fn fill_checksum_sector(bps: usize, sum: u32) -> Vec<u8> {
    let mut sec = vec![0u8; bps];
    for chunk in sec.as_chunks_mut::<4>().0 {
        *chunk = sum.to_le_bytes();
    }
    sec
}

fn decode_exfat_label(entry: &[u8]) -> Option<String> {
    let len = usize::from(*entry.get(EX_LABEL_LENGTH)?).min(EX_MAX_LABEL_UNITS);
    if len == 0 {
        return None;
    }
    let units: Vec<u16> = (0..len)
        .filter_map(|i| {
            let off = EX_LABEL_CHARS + i * 2;
            Some(u16::from_le_bytes(*entry.get(off..)?.first_chunk()?))
        })
        .collect();
    let s = String::from_utf16_lossy(&units);
    (!s.is_empty()).then_some(s)
}

fn encode_exfat_label(label: &str) -> Result<(Vec<u16>, Option<String>)> {
    if label.is_empty() {
        return Ok((Vec::new(), None));
    }
    for ch in label.chars() {
        if ch.is_control() || matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            return Err(Error::Usage(format!(
                "exFAT volume label contains illegal character '{ch}'"
            )));
        }
    }
    let units: Vec<u16> = label.encode_utf16().collect();
    if units.len() > EX_MAX_LABEL_UNITS {
        return Err(Error::Usage(format!(
            "exFAT volume label '{}' is {} UTF-16 code units (maximum is {EX_MAX_LABEL_UNITS})",
            label,
            units.len()
        )));
    }
    Ok((units, Some(label.to_owned())))
}

pub(crate) fn probe(region_len: u64, read_at: &impl Fn(u64, &mut [u8]) -> Result<()>) -> bool {
    if region_len < 512 {
        return false;
    }
    let mut sec0 = [0u8; 512];
    if read_at(0, &mut sec0).is_err() {
        return false;
    }
    boot::recognize(&sec0).is_some_and(|b| b.kind == Kind::Exfat)
}

fn read_fat_next(
    geom: &boot::Geometry,
    cluster: u32,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Option<u32> {
    if !geom.valid(cluster) {
        return None;
    }
    let off = geom
        .fat_offset
        .checked_add(u64::from(geom.active_fat).checked_mul(geom.fat_bytes)?)?
        .checked_add(u64::from(cluster) * 4)?;
    let mut b = [0u8; 4];
    read_at(off, &mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

fn scan_root_label_slot(
    geom: &boot::Geometry,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<ExfatLabelScan> {
    let mut existing = None;
    let mut deleted_label = None;
    let mut first_end_slot = None;
    let mut seen = BTreeSet::new();
    let mut cur = geom.root_cluster;

    while (2..0xFFFF_FFF8).contains(&cur) && seen.insert(cur) && seen.len() <= 4096 {
        let off = geom
            .cluster_offset(cur)
            .ok_or_else(|| Error::Invalid(format!("exFAT root cluster {cur} out of bounds")))?;
        let mut buf = vec![0u8; geom.cluster_bytes as usize];
        read_at(off, &mut buf)?;
        let count = buf.len() / 32;
        let mut skip_secondaries = 0usize;
        let mut hit_end = false;
        for i in 0..count {
            let at = i * 32;
            let entry = &buf[at..at + 32];
            let ty = entry[EX_TYPE];
            if skip_secondaries > 0 {
                skip_secondaries -= 1;
                continue;
            }
            if ty == 0x00 {
                if first_end_slot.is_none() {
                    first_end_slot = Some(off + at as u64);
                }
                hit_end = true;
                break;
            }
            if ty == EX_LABEL {
                let mut raw = [0u8; 32];
                raw.copy_from_slice(entry);
                existing = Some((off + at as u64, raw));
                break;
            }
            if ty == EX_LABEL_DELETED && deleted_label.is_none() {
                deleted_label = Some(off + at as u64);
            }
            if ty == EX_FILE || ty == 0x05 {
                skip_secondaries = usize::from(entry[EX_SECONDARY_COUNT]);
            }
        }
        if existing.is_some() || hit_end {
            break;
        }
        match read_fat_next(geom, cur, read_at) {
            Some(next) => cur = next,
            None => break,
        }
    }
    Ok((existing, deleted_label, first_end_slot))
}

pub(crate) fn inspect(
    _region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<FsMetaInfo> {
    let mut sec0 = [0u8; 512];
    read_at(0, &mut sec0)?;
    let b =
        boot::recognize(&sec0).ok_or_else(|| Error::Invalid("invalid exFAT boot sector".into()))?;
    let geom = &b.geometry;
    let flags = u16::from_le_bytes([sec0[EXFAT_VOLUME_FLAGS], sec0[EXFAT_VOLUME_FLAGS + 1]]);
    let dirty = flags & EXFAT_DIRTY_BIT != 0;
    let (existing, _, _) = scan_root_label_slot(geom, read_at).unwrap_or((None, None, None));
    let label = existing.and_then(|(_, raw)| decode_exfat_label(&raw));

    let bps = geom.bytes_per_sector as usize;
    let mut warnings = Vec::new();
    let main_len = bps * (EXFAT_CHECKSUMMED_SECTORS as usize + 1);
    let mut main_buf = vec![0u8; main_len];
    if read_at(0, &mut main_buf).is_ok() {
        let sum = boot_checksum(&main_buf, bps);
        let stored_off = bps * EXFAT_CHECKSUMMED_SECTORS as usize;
        let ok = main_buf[stored_off..stored_off + bps]
            .as_chunks::<4>()
            .0
            .iter()
            .all(|c| u32::from_le_bytes(*c) == sum);
        if !ok {
            warnings.push("EXFAT_MAIN_CHECKSUM_BAD main boot region checksum mismatch".into());
        }
    }

    Ok(FsMetaInfo {
        filesystem: "exfat".into(),
        fs_version: None,
        label,
        uuid: Some(format_serial32(geom.serial)),
        uuid_kind: Some("serial32".into()),
        dirty: Some(dirty),
        dirty_reason: dirty.then(|| "VolumeDirty flag (bit 1 of VolumeFlags) is set".into()),
        max_label_len: Some(EX_MAX_LABEL_UNITS),
        label_charset: Some("utf-16le (max 11)".into()),
        warnings,
        editable_fields: vec!["label".into(), "uuid".into(), "clear_dirty".into()],
    })
}

pub(crate) fn plan_edit(
    region_start: u64,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    label: Option<&str>,
    uuid: Option<&str>,
    clear_dirty: bool,
) -> Result<EditPlan> {
    let mut sec0 = [0u8; 512];
    read_at(0, &mut sec0)?;
    let b =
        boot::recognize(&sec0).ok_or_else(|| Error::Invalid("invalid exFAT boot sector".into()))?;
    let geom = &b.geometry;
    if geom.kind != Kind::Exfat {
        return Err(Error::Invalid("not an exFAT volume".into()));
    }
    let bps = geom.bytes_per_sector as usize;
    let boot_region_bytes = (bps as u64) * 12;
    if region_len < (bps as u64) * 24 {
        return Err(Error::Invalid(
            "exFAT region too small for main and backup boot regions (24 sectors)".into(),
        ));
    }

    let (existing, deleted_label, first_end_slot) = scan_root_label_slot(geom, read_at)?;
    let old_label = existing.and_then(|(_, raw)| decode_exfat_label(&raw));
    let old_serial = geom.serial;
    let old_flags = u16::from_le_bytes([sec0[EXFAT_VOLUME_FLAGS], sec0[EXFAT_VOLUME_FLAGS + 1]]);
    let old_dirty = old_flags & EXFAT_DIRTY_BIT != 0;

    let new_label = match label {
        Some(s) => Some(encode_exfat_label(s)?),
        None => None,
    };
    let new_serial = match uuid {
        Some(u) if u.eq_ignore_ascii_case("random") => Some(random_u32()),
        Some(u) => Some(parse_hex_u32(u)?),
        None => None,
    };

    let mut edits = Vec::new();
    let mut patches = Vec::new();
    let warnings = Vec::new();

    if let Some((units, display)) = new_label {
        let mut entry = [0u8; 32];
        entry[EX_TYPE] = if units.is_empty() {
            EX_LABEL_DELETED
        } else {
            EX_LABEL
        };
        entry[EX_LABEL_LENGTH] = units.len() as u8;
        for (i, u) in units.iter().enumerate() {
            let off = EX_LABEL_CHARS + i * 2;
            entry[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        let target_rel = existing
            .map(|(off, _)| off)
            .or(deleted_label)
            .or(first_end_slot)
            .ok_or_else(|| {
                Error::Output(
                    "INSUFFICIENT_SPACE: exFAT root directory has no free slot for volume label entry"
                        .into(),
                )
            })?;
        let abs = region_start + target_rel;
        let lbl = "exFAT root directory volume label (0x83)".to_owned();
        patches.push(Patch {
            offset: abs,
            bytes: entry.to_vec(),
            label: lbl.clone(),
        });
        edits.push(FieldEdit {
            field: "label".into(),
            before: old_label,
            after: display,
            ranges: vec![(abs, 32u64, lbl)],
        });
    }

    if new_serial.is_some() || clear_dirty {
        let mut boot_ranges = Vec::new();
        for (copy_name, rel_base) in [("main", 0u64), ("backup", boot_region_bytes)] {
            let mut region = vec![0u8; boot_region_bytes as usize];
            read_at(rel_base, &mut region)?;
            if let Some(serial) = new_serial {
                region[EXFAT_SERIAL..EXFAT_SERIAL + 4].copy_from_slice(&serial.to_le_bytes());
            }
            if clear_dirty {
                let flags = u16::from_le_bytes([
                    region[EXFAT_VOLUME_FLAGS],
                    region[EXFAT_VOLUME_FLAGS + 1],
                ]);
                let cleared = flags & !EXFAT_DIRTY_BIT;
                region[EXFAT_VOLUME_FLAGS..EXFAT_VOLUME_FLAGS + 2]
                    .copy_from_slice(&cleared.to_le_bytes());
            }
            let sum = boot_checksum(&region, bps);
            let sum_sector = fill_checksum_sector(bps, sum);
            let csum_off = bps * EXFAT_CHECKSUMMED_SECTORS as usize;
            region[csum_off..csum_off + bps].copy_from_slice(&sum_sector);

            // Write boot sector 0/12 and checksum sector 11/23 cleanly.
            let abs_s0 = region_start + rel_base;
            let s0_lbl = format!("exFAT {copy_name} boot sector");
            patches.push(Patch {
                offset: abs_s0,
                bytes: region[..bps].to_vec(),
                label: s0_lbl.clone(),
            });
            boot_ranges.push((abs_s0, bps as u64, s0_lbl));

            let abs_cs = region_start + rel_base + csum_off as u64;
            let cs_lbl = format!("exFAT {copy_name} boot checksum sector");
            patches.push(Patch {
                offset: abs_cs,
                bytes: sum_sector,
                label: cs_lbl.clone(),
            });
            boot_ranges.push((abs_cs, bps as u64, cs_lbl));
        }

        if let Some(serial) = new_serial {
            edits.push(FieldEdit {
                field: "uuid".into(),
                before: Some(format_serial32(old_serial)),
                after: Some(format_serial32(serial)),
                ranges: boot_ranges.clone(),
            });
        }
        if clear_dirty {
            edits.push(FieldEdit {
                field: "dirty".into(),
                before: Some(old_dirty.to_string()),
                after: Some("false".into()),
                ranges: boot_ranges,
            });
        }
    }

    Ok(("exfat".into(), edits, patches, warnings))
}
