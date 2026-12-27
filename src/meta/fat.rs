//! FAT12/FAT16/FAT32 volume metadata inspection and safe mount-free editing.
//!
//! Strictly follows the public Microsoft FAT32 File System Specification (fatgen103):
//! - BPB volume label: `0x2B` (11 bytes, FAT12/16) or `0x47` (11 bytes, FAT32) when ext sig `0x29`.
//! - BPB volume serial: `0x27` (`u32` LE, FAT12/16) or `0x43` (`u32` LE, FAT32).
//! - Dirty bit: `bs_reserved1 & 0x01` (`0x25` FAT16 / `0x41` FAT32) and `FAT[1]` clean-shutdown bit
//!   (`0x4000` FAT16 / `0x0800_0000` FAT32).
//! - Root directory `ATTR_VOLUME_ID` (`0x08`) entry stays synchronized with BPB label and FAT32
//!   backup boot sector (sector 6 by default) so `fsck.vfat -n` exits 0 with zero mismatches.

use super::{EditPlan, FieldEdit, FsMetaInfo, Patch, format_serial32, parse_hex_u32, random_u32};

type LabelSlotScan = (Option<(u64, [u8; 32])>, Option<u64>);
use crate::error::{Error, Result};
use crate::fs_fat::{Kind, boot, layout::*};
use chrono::{Datelike, Timelike, Utc};
use std::collections::BTreeSet;

const FAT16_RESERVED1_OFF: usize = 0x25;
const FAT32_RESERVED1_OFF: usize = 0x41;
const FAT16_CLN_SHUT_BIT: u32 = 0x4000;
const FAT32_CLN_SHUT_BIT: u32 = 0x0800_0000;

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(off..)?.first_chunk()?))
}

fn decode_fat_label(raw: &[u8]) -> Option<String> {
    if raw.len() != 11 {
        return None;
    }
    let text: String = raw
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '?'
            }
        })
        .collect();
    let trimmed = text.trim_end();
    if trimmed.is_empty() || trimmed == "NO NAME" {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn encode_fat_label(input: &str) -> Result<([u8; 11], Option<String>)> {
    if input.is_empty() {
        return Ok((*b"NO NAME    ", None));
    }
    if !input.is_ascii() {
        return Err(Error::Usage(
            "FAT volume label must contain ASCII characters only (max 11 chars)".into(),
        ));
    }
    let up = input.to_ascii_uppercase();
    if up.len() > 11 {
        return Err(Error::Usage(format!(
            "FAT volume label '{}' is {} chars (maximum is 11 chars)",
            input,
            up.len()
        )));
    }
    for ch in up.chars() {
        if ch.is_ascii_control()
            || matches!(
                ch,
                '*' | '?'
                    | '.'
                    | ','
                    | ';'
                    | ':'
                    | '/'
                    | '\\'
                    | '|'
                    | '+'
                    | '='
                    | '<'
                    | '>'
                    | '['
                    | ']'
                    | '"'
            )
        {
            return Err(Error::Usage(format!(
                "FAT volume label contains illegal character '{ch}'"
            )));
        }
    }
    let mut raw = [b' '; 11];
    raw[..up.len()].copy_from_slice(up.as_bytes());
    let display = up.trim_end().to_owned();
    let shown = (!display.is_empty() && display != "NO NAME").then_some(display);
    Ok((raw, shown))
}

fn dos_now() -> (u16, u16) {
    let now = Utc::now();
    let year = (now.year() - 1980).clamp(0, 127) as u16;
    let date = (year << 9) | ((now.month() as u16) << 5) | (now.day() as u16);
    let time =
        ((now.hour() as u16) << 11) | ((now.minute() as u16) << 5) | ((now.second() as u16) / 2);
    (date, time)
}

pub(crate) fn probe(region_len: u64, read_at: &impl Fn(u64, &mut [u8]) -> Result<()>) -> bool {
    if region_len < 512 {
        return false;
    }
    let mut sec0 = [0u8; 512];
    if read_at(0, &mut sec0).is_err() {
        return false;
    }
    matches!(
        boot::recognize(&sec0).map(|b| b.kind),
        Some(Kind::Fat12 | Kind::Fat16 | Kind::Fat32)
    )
}

fn read_fat1_entry(
    geom: &boot::Geometry,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Option<u32> {
    let active_off = geom
        .fat_offset
        .checked_add(u64::from(geom.active_fat).checked_mul(geom.fat_bytes)?)?;
    match geom.kind {
        Kind::Fat16 => {
            let mut b = [0u8; 2];
            read_at(active_off + 2, &mut b).ok()?;
            Some(u32::from(u16::from_le_bytes(b)))
        }
        Kind::Fat32 => {
            let mut b = [0u8; 4];
            read_at(active_off + 4, &mut b).ok()?;
            Some(u32::from_le_bytes(b))
        }
        _ => None,
    }
}

fn read_fat_next(
    geom: &boot::Geometry,
    cluster: u32,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Option<u32> {
    if !geom.valid(cluster) {
        return None;
    }
    let active_off = geom
        .fat_offset
        .checked_add(u64::from(geom.active_fat).checked_mul(geom.fat_bytes)?)?;
    match geom.kind {
        Kind::Fat32 => {
            let off = active_off + u64::from(cluster) * 4;
            let mut b = [0u8; 4];
            read_at(off, &mut b).ok()?;
            Some(u32::from_le_bytes(b) & FAT32_MASK)
        }
        _ => None,
    }
}

/// Locate root directory sectors `(byte_offset, byte_len)` on FAT12/16 (fixed) or FAT32 (chain).
fn root_dir_spans(
    geom: &boot::Geometry,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<Vec<(u64, u64)>> {
    match geom.kind {
        Kind::Fat12 | Kind::Fat16 => Ok(vec![(geom.root_offset, geom.root_bytes)]),
        Kind::Fat32 => {
            let mut spans = Vec::new();
            let mut seen = BTreeSet::new();
            let mut cur = geom.root_cluster;
            while (2..0x0FFF_FFF8).contains(&cur) && seen.insert(cur) && seen.len() <= 4096 {
                let off = geom.cluster_offset(cur).ok_or_else(|| {
                    Error::Invalid(format!("FAT32 root cluster {cur} out of bounds"))
                })?;
                spans.push((off, u64::from(geom.cluster_bytes)));
                match read_fat_next(geom, cur, read_at) {
                    Some(next) => cur = next,
                    None => break,
                }
            }
            Ok(spans)
        }
        Kind::Exfat => Err(Error::Invalid("unexpected exFAT in FAT handler".into())),
    }
}

/// Scan root directory for `(existing_vol_id_entry_off_and_raw, first_free_slot_off)`.
fn scan_root_label_slot(
    geom: &boot::Geometry,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<LabelSlotScan> {
    let spans = root_dir_spans(geom, read_at)?;
    let mut existing = None;
    let mut first_free = None;
    let mut hit_end = false;
    for (span_off, span_len) in spans {
        let count = span_len / DIR_ENTRY as u64;
        let mut buf = vec![0u8; span_len as usize];
        read_at(span_off, &mut buf)?;
        for i in 0..count {
            let off_in = (i as usize) * DIR_ENTRY;
            let entry = &buf[off_in..off_in + DIR_ENTRY];
            let first = entry[0];
            let abs = span_off + off_in as u64;
            if first == 0x00 {
                if first_free.is_none() {
                    first_free = Some(abs);
                }
                hit_end = true;
                break;
            }
            if first == DIR_DELETED {
                if first_free.is_none() {
                    first_free = Some(abs);
                }
                continue;
            }
            let attr = entry[DIR_ATTR];
            if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
                continue;
            }
            if attr & ATTR_VOLUME_ID != 0 {
                let mut raw = [0u8; 32];
                raw.copy_from_slice(entry);
                existing = Some((abs, raw));
                break;
            }
        }
        if existing.is_some() || hit_end {
            break;
        }
    }
    Ok((existing, first_free))
}

pub(crate) fn inspect(
    _region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<FsMetaInfo> {
    let mut sec0 = [0u8; 512];
    read_at(0, &mut sec0)?;
    let b =
        boot::recognize(&sec0).ok_or_else(|| Error::Invalid("invalid FAT boot sector".into()))?;
    let geom = &b.geometry;
    let (existing, _) = scan_root_label_slot(geom, read_at).unwrap_or((None, None));
    let dir_label = existing.and_then(|(_, raw)| decode_fat_label(&raw[..11]));
    let label = dir_label.or_else(|| geom.label.clone());

    let (dirty_off, clean_bit) = match geom.kind {
        Kind::Fat16 => (Some(FAT16_RESERVED1_OFF), Some(FAT16_CLN_SHUT_BIT)),
        Kind::Fat32 => (Some(FAT32_RESERVED1_OFF), Some(FAT32_CLN_SHUT_BIT)),
        _ => (None, None),
    };
    let mut dirty = false;
    let mut reasons = Vec::new();
    if let Some(off) = dirty_off
        && sec0[off] & 0x01 != 0
    {
        dirty = true;
        reasons.push("boot sector dirty bit is set");
    }
    if let Some(bit) = clean_bit
        && let Some(fat1) = read_fat1_entry(geom, read_at)
        && fat1 & bit == 0
    {
        dirty = true;
        reasons.push("FAT[1] clean-shutdown bit is cleared");
    }
    let dirty_reason = (!reasons.is_empty()).then(|| reasons.join("; "));
    let editable_fields = match geom.kind {
        Kind::Fat12 => Vec::new(),
        _ => vec!["label".into(), "uuid".into(), "clear_dirty".into()],
    };
    let mut warnings = Vec::new();
    if geom.kind == Kind::Fat12 {
        warnings.push("FAT12 metadata editing is not supported; inspection is read-only.".into());
    }
    Ok(FsMetaInfo {
        filesystem: geom.kind.name().into(),
        fs_version: None,
        label,
        uuid: Some(format_serial32(geom.serial)),
        uuid_kind: Some("serial32".into()),
        dirty: matches!(geom.kind, Kind::Fat16 | Kind::Fat32).then_some(dirty),
        dirty_reason,
        max_label_len: Some(11),
        label_charset: Some("ascii-upper (max 11)".into()),
        warnings,
        editable_fields,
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
        boot::recognize(&sec0).ok_or_else(|| Error::Invalid("invalid FAT boot sector".into()))?;
    let geom = &b.geometry;
    if !matches!(geom.kind, Kind::Fat16 | Kind::Fat32) {
        return Err(Error::Output(
            "UNSUPPORTED_FEATURE: FAT12 metadata editing is not supported".into(),
        ));
    }

    let (sig_off, id_off, lbl_off, rsv1_off, clean_bit) = match geom.kind {
        Kind::Fat16 => (
            BOOT_SIGNATURE_16,
            VOLUME_ID_16,
            VOLUME_LABEL_16,
            FAT16_RESERVED1_OFF,
            FAT16_CLN_SHUT_BIT,
        ),
        Kind::Fat32 => (
            BOOT_SIGNATURE_32,
            VOLUME_ID_32,
            VOLUME_LABEL_32,
            FAT32_RESERVED1_OFF,
            FAT32_CLN_SHUT_BIT,
        ),
        _ => unreachable!(),
    };

    let (existing_dir, first_free) = scan_root_label_slot(geom, read_at)?;
    let old_label = existing_dir
        .and_then(|(_, raw)| decode_fat_label(&raw[..11]))
        .or_else(|| geom.label.clone());
    let old_serial = geom.serial;
    let old_dirty = sec0[rsv1_off] & 0x01 != 0
        || read_fat1_entry(geom, read_at).is_some_and(|v| v & clean_bit == 0);

    let new_label = match label {
        Some(s) => Some(encode_fat_label(s)?),
        None => None,
    };
    let new_serial = match uuid {
        Some(u) if u.eq_ignore_ascii_case("random") => Some(random_u32()),
        Some(u) => Some(parse_hex_u32(u)?),
        None => None,
    };

    let mut boot_modified = false;
    let mut new_sec0 = sec0;
    let mut warnings = Vec::new();
    let mut edits = Vec::new();
    let mut patches = Vec::new();

    if (new_label.is_some() || new_serial.is_some()) && new_sec0[sig_off] != 0x29 {
        return Err(Error::Output(
            "UNSUPPORTED_FEATURE: FAT boot sector lacks extended BPB signature 0x29".into(),
        ));
    }

    if let Some((raw_lbl, _)) = &new_label {
        new_sec0[lbl_off..lbl_off + 11].copy_from_slice(raw_lbl);
        boot_modified = true;
    }
    if let Some(serial) = new_serial {
        new_sec0[id_off..id_off + 4].copy_from_slice(&serial.to_le_bytes());
        boot_modified = true;
    }
    if clear_dirty && (new_sec0[rsv1_off] & 0x01 != 0) {
        new_sec0[rsv1_off] &= !0x01;
        boot_modified = true;
    }

    let mut boot_ranges = Vec::new();
    if boot_modified {
        let abs0 = region_start;
        boot_ranges.push((abs0, 512u64, "FAT primary boot sector".to_owned()));
        patches.push(Patch {
            offset: abs0,
            bytes: new_sec0.to_vec(),
            label: "FAT primary boot sector".into(),
        });

        if geom.kind == Kind::Fat32 {
            let bkp_sec = u64::from(le16(&sec0, BACKUP_BOOT).unwrap_or(0));
            let bps = u64::from(geom.bytes_per_sector);
            if bkp_sec > 0 {
                let rel_bkp = bkp_sec.saturating_mul(bps);
                if rel_bkp.saturating_add(512) <= region_len {
                    let mut bkp = [0u8; 512];
                    if read_at(rel_bkp, &mut bkp).is_ok()
                        && bkp[SIGNATURE..SIGNATURE + 2] == [0x55, 0xAA]
                    {
                        if let Some((raw_lbl, _)) = &new_label {
                            bkp[lbl_off..lbl_off + 11].copy_from_slice(raw_lbl);
                        }
                        if let Some(serial) = new_serial {
                            bkp[id_off..id_off + 4].copy_from_slice(&serial.to_le_bytes());
                        }
                        if clear_dirty {
                            bkp[rsv1_off] &= !0x01;
                        }
                        let abs_bkp = region_start + rel_bkp;
                        boot_ranges.push((
                            abs_bkp,
                            512u64,
                            format!("FAT32 backup boot sector (sector {bkp_sec})"),
                        ));
                        patches.push(Patch {
                            offset: abs_bkp,
                            bytes: bkp.to_vec(),
                            label: format!("FAT32 backup boot sector (sector {bkp_sec})"),
                        });
                    }
                }
            }
        }
    }

    let mut label_ranges = boot_ranges.clone();
    if let Some((raw_lbl, display)) = new_label {
        if let Some((entry_rel, mut entry)) = existing_dir {
            entry[..11].copy_from_slice(&raw_lbl);
            entry[DIR_ATTR] = ATTR_VOLUME_ID;
            let abs_e = region_start + entry_rel;
            let lbl = "FAT root directory volume label entry".to_owned();
            label_ranges.push((abs_e, 32u64, lbl.clone()));
            patches.push(Patch {
                offset: abs_e,
                bytes: entry.to_vec(),
                label: lbl,
            });
        } else if display.is_some() {
            let slot_rel = first_free.ok_or_else(|| {
                Error::Output("INSUFFICIENT_SPACE: FAT root directory has no free slot for volume label entry".into())
            })?;
            let (date, time) = dos_now();
            let mut entry = [0u8; 32];
            entry[..11].copy_from_slice(&raw_lbl);
            entry[DIR_ATTR] = ATTR_VOLUME_ID;
            entry[DIR_WRITE_TIME..DIR_WRITE_TIME + 2].copy_from_slice(&time.to_le_bytes());
            entry[DIR_WRITE_DATE..DIR_WRITE_DATE + 2].copy_from_slice(&date.to_le_bytes());
            let abs_e = region_start + slot_rel;
            let lbl = "FAT root directory new volume label entry".to_owned();
            label_ranges.push((abs_e, 32u64, lbl.clone()));
            patches.push(Patch {
                offset: abs_e,
                bytes: entry.to_vec(),
                label: lbl,
            });
        } else {
            warnings.push(
                "No existing root directory volume label entry to clear; BPB set to NO NAME."
                    .into(),
            );
        }
        edits.push(FieldEdit {
            field: "label".into(),
            before: old_label,
            after: display,
            ranges: label_ranges,
        });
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
        let mut dirty_ranges = Vec::new();
        if sec0[rsv1_off] & 0x01 != 0 {
            dirty_ranges.extend(boot_ranges.iter().cloned());
        }
        for copy in 0..geom.fat_copies {
            let fat_off = geom.fat_offset + u64::from(copy) * geom.fat_bytes;
            match geom.kind {
                Kind::Fat16 => {
                    let off = fat_off + 2;
                    let mut b = [0u8; 2];
                    read_at(off, &mut b)?;
                    let val = u16::from_le_bytes(b);
                    let updated = val | (clean_bit as u16);
                    if updated != val {
                        let abs = region_start + off;
                        let lbl = format!("FAT16 copy {copy} FAT[1] clean-shutdown bit");
                        dirty_ranges.push((abs, 2u64, lbl.clone()));
                        patches.push(Patch {
                            offset: abs,
                            bytes: updated.to_le_bytes().to_vec(),
                            label: lbl,
                        });
                    }
                }
                Kind::Fat32 => {
                    let off = fat_off + 4;
                    let mut b = [0u8; 4];
                    read_at(off, &mut b)?;
                    let val = u32::from_le_bytes(b);
                    let updated = val | clean_bit;
                    if updated != val {
                        let abs = region_start + off;
                        let lbl = format!("FAT32 copy {copy} FAT[1] clean-shutdown bit");
                        dirty_ranges.push((abs, 4u64, lbl.clone()));
                        patches.push(Patch {
                            offset: abs,
                            bytes: updated.to_le_bytes().to_vec(),
                            label: lbl,
                        });
                    }
                }
                _ => {}
            }
        }
        edits.push(FieldEdit {
            field: "dirty".into(),
            before: Some(old_dirty.to_string()),
            after: Some("false".into()),
            ranges: dirty_ranges,
        });
    }

    Ok((geom.kind.name().into(), edits, patches, warnings))
}
