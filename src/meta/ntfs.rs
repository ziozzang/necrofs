//! NTFS volume metadata inspection and safe mount-free editing.
//!
//! Strictly follows public NTFS on-disk format documentation:
//! - Primary VBR at sector 0; Backup VBR at `total_sectors * bytes_per_sector`.
//! - Volume serial number (64-bit LE) at offset `0x48` in both VBRs.
//! - `$Volume` (MFT record 3):
//!   - `$VOLUME_NAME` (`0x60`): resident UTF-16LE label (up to 32 chars).
//!   - `$VOLUME_INFORMATION` (`0x70`): version `major.minor` and flags (`0x0001` = dirty).
//! - Modified MFT record 3 is USA-sealed and mirrored to `$MFTMirr` record 3 so `ntfsfix -n`
//!   exits 0 with zero mismatches.

use super::{EditPlan, FieldEdit, FsMetaInfo, Patch, format_serial64, parse_hex_u64, random_u64};
use crate::error::{Error, Result};
use crate::fs_ntfs::layout::*;
use crate::fs_ntfs::mft::apply_fixups;
use crate::fs_ntfs::runs::{self, DataRun};

const REC_MFTMIRR: u64 = 1;
const REC_LOGFILE: u64 = 2;
const REC_VOLUME: u64 = 3;
const AT_BITMAP_OR_END: u32 = ATTR_END;
const MAX_LABEL_UNITS: usize = 32;
const RESTART_VOLUME_IS_CLEAN: u16 = 0x0002;
const LOGFILE_NO_CLIENT: u16 = 0xFFFF;
const REC_NEXT_ATTR_ID: usize = 0x28;
const MAX_RUNS: usize = 65_536;

fn g8(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}
fn g16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(off..)?.first_chunk()?))
}
fn g32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(off..)?.first_chunk()?))
}
fn g64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(off..)?.first_chunk()?))
}
fn p16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn p32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn unseal(buf: &mut [u8], what: &str) -> Result<()> {
    apply_fixups(buf, REC_USA_OFFSET, REC_USA_COUNT)
        .map_err(|code| Error::Invalid(format!("{what} failed USA fixup check ({code})")))
}

fn seal(buf: &mut [u8]) -> Result<()> {
    let usa_off = usize::from(
        g16(buf, REC_USA_OFFSET)
            .ok_or_else(|| Error::Invalid("truncated NTFS USA offset".into()))?,
    );
    let count = usize::from(
        g16(buf, REC_USA_COUNT).ok_or_else(|| Error::Invalid("truncated NTFS USA count".into()))?,
    );
    if count < 2 || count.saturating_sub(1).saturating_mul(512) > buf.len() {
        return Err(Error::Invalid(
            "invalid NTFS Update Sequence Array geometry".into(),
        ));
    }
    let mut usn = g16(buf, usa_off)
        .ok_or_else(|| Error::Invalid("truncated NTFS USA sequence".into()))?
        .wrapping_add(1);
    if usn == 0 || usn == 0xFFFF {
        usn = 1;
    }
    p16(buf, usa_off, usn);
    for i in 0..count - 1 {
        let tail = (i + 1) * 512 - 2;
        let saved = [buf[tail], buf[tail + 1]];
        buf[usa_off + 2 + i * 2..usa_off + 4 + i * 2].copy_from_slice(&saved);
        p16(buf, tail, usn);
    }
    Ok(())
}

#[derive(Clone)]
struct RawAttr {
    ty: u32,
    id: u16,
    nonres: bool,
    name_len: u8,
    bytes: Vec<u8>,
}

fn parse_raw_attrs(rec: &[u8]) -> Result<Vec<RawAttr>> {
    let first = usize::from(
        g16(rec, REC_FIRST_ATTR).ok_or_else(|| Error::Invalid("truncated NTFS record".into()))?,
    );
    let used = (g32(rec, REC_BYTES_USED)
        .ok_or_else(|| Error::Invalid("truncated NTFS bytes_used".into()))?
        as usize)
        .min(rec.len());
    let mut pos = first;
    let mut out = Vec::new();
    while pos + 4 <= used {
        let ty = g32(rec, pos).ok_or_else(|| Error::Invalid("truncated NTFS attr type".into()))?;
        if ty == AT_BITMAP_OR_END {
            break;
        }
        let len = g32(rec, pos + ATTR_LENGTH)
            .ok_or_else(|| Error::Invalid("truncated NTFS attr len".into()))?
            as usize;
        if len < ATTR_RES_HEADER_LEN || !len.is_multiple_of(8) || pos.saturating_add(len) > used {
            return Err(Error::Invalid(
                "NTFS MFT record contains malformed attribute header".into(),
            ));
        }
        let nonres = rec[pos + ATTR_NON_RESIDENT] != 0;
        let name_len = rec[pos + ATTR_NAME_LEN];
        let id = g16(rec, pos + ATTR_ID).unwrap_or(0);
        out.push(RawAttr {
            ty,
            id,
            nonres,
            name_len,
            bytes: rec[pos..pos + len].to_vec(),
        });
        if out.len() > 256 {
            return Err(Error::Invalid(
                "NTFS MFT record has too many attributes".into(),
            ));
        }
        pos += len;
    }
    Ok(out)
}

fn attr_res_value(raw: &[u8]) -> Result<&[u8]> {
    if raw.len() < ATTR_RES_HEADER_LEN || raw[ATTR_NON_RESIDENT] != 0 {
        return Err(Error::Invalid("expected resident NTFS attribute".into()));
    }
    let vlen = g32(raw, ATTR_RES_VALUE_LEN).unwrap_or(0) as usize;
    let voff = usize::from(g16(raw, ATTR_RES_VALUE_OFFSET).unwrap_or(0));
    raw.get(
        voff..voff
            .checked_add(vlen)
            .ok_or_else(|| Error::Invalid("NTFS value overflow".into()))?,
    )
    .ok_or_else(|| Error::Invalid("NTFS resident value out of bounds".into()))
}

fn build_res_attr(ty: u32, id: u16, value: &[u8]) -> Vec<u8> {
    let val_off = ATTR_RES_HEADER_LEN;
    let total = (val_off + value.len()).next_multiple_of(8);
    let mut a = vec![0u8; total];
    p32(&mut a, ATTR_TYPE, ty);
    p32(&mut a, ATTR_LENGTH, total as u32);
    a[ATTR_NON_RESIDENT] = 0;
    a[ATTR_NAME_LEN] = 0;
    p16(&mut a, ATTR_NAME_OFFSET, ATTR_RES_HEADER_LEN as u16);
    p16(&mut a, ATTR_ID, id);
    p32(&mut a, ATTR_RES_VALUE_LEN, value.len() as u32);
    p16(&mut a, ATTR_RES_VALUE_OFFSET, val_off as u16);
    a[val_off..val_off + value.len()].copy_from_slice(value);
    a
}

fn parse_nr_runs(raw: &[u8]) -> Result<(Vec<DataRun>, u64)> {
    if raw.len() < ATTR_NR_HEADER_LEN || raw[ATTR_NON_RESIDENT] == 0 {
        return Err(Error::Invalid(
            "expected non-resident NTFS attribute".into(),
        ));
    }
    let run_off = usize::from(g16(raw, ATTR_NR_RUN_OFFSET).unwrap_or(0));
    let data_size = g64(raw, ATTR_NR_DATA_SIZE).unwrap_or(0);
    let slice = raw
        .get(run_off..)
        .ok_or_else(|| Error::Invalid("NTFS runlist offset out of bounds".into()))?;
    let parsed = runs::decode(slice, 0, MAX_RUNS)?;
    Ok((parsed, data_size))
}

fn map_stream_offset(
    runs: &[DataRun],
    cluster_bytes: u64,
    off: u64,
    len: u64,
) -> Result<Vec<(u64, u64, usize)>> {
    let mut out = Vec::new();
    let end = off
        .checked_add(len)
        .ok_or_else(|| Error::Invalid("NTFS stream offset overflow".into()))?;
    let mut pos = off;
    while pos < end {
        let vcn = pos / cluster_bytes;
        let in_cl = pos % cluster_bytes;
        let mut found = None;
        for r in runs {
            if vcn >= r.vcn && vcn < r.vcn.saturating_add(r.length) {
                found = Some(r);
                break;
            }
        }
        let r = found.ok_or_else(|| Error::Invalid(format!("NTFS VCN {vcn} is not mapped")))?;
        let lcn = r
            .lcn
            .ok_or_else(|| Error::Invalid(format!("NTFS metadata VCN {vcn} is sparse")))?;
        let run_rem = (r.length - (vcn - r.vcn)) * cluster_bytes - in_cl;
        let take = (end - pos).min(run_rem);
        let phys = lcn
            .checked_mul(cluster_bytes)
            .and_then(|b| b.checked_add(in_cl))
            .ok_or_else(|| Error::Invalid("NTFS physical offset overflow".into()))?;
        out.push((phys, take, (pos - off) as usize));
        pos += take;
    }
    Ok(out)
}

fn read_stream(
    runs: &[DataRun],
    cluster_bytes: u64,
    off: u64,
    len: usize,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    for (phys, take, dst) in map_stream_offset(runs, cluster_bytes, off, len as u64)? {
        read_at(phys, &mut buf[dst..dst + take as usize])?;
    }
    Ok(buf)
}

fn load_mft_context(
    geom: &BootGeometry,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<(Vec<DataRun>, Vec<DataRun>, u64)> {
    let cluster = u64::from(geom.cluster_bytes);
    let rec_len = geom.mft_record_size as usize;
    let mft_off = geom
        .cluster_offset(geom.mft_lcn)
        .ok_or_else(|| Error::Invalid("NTFS $MFT LCN out of bounds".into()))?;
    let mut rec0 = vec![0u8; rec_len];
    read_at(mft_off, &mut rec0)?;
    if rec0.get(..4) != Some(MFT_MAGIC.as_slice()) {
        return Err(Error::Invalid("NTFS record 0 lacks FILE signature".into()));
    }
    unseal(&mut rec0, "MFT record 0")?;
    let attrs0 = parse_raw_attrs(&rec0)?;
    let data0 = attrs0
        .iter()
        .find(|a| a.ty == AT_DATA && a.name_len == 0 && a.nonres)
        .ok_or_else(|| Error::Invalid("NTFS $MFT lacks non-resident $DATA".into()))?;
    let (mft_runs, _) = parse_nr_runs(&data0.bytes)?;

    let mut rec1 = read_stream(
        &mft_runs,
        cluster,
        REC_MFTMIRR * u64::from(geom.mft_record_size),
        rec_len,
        read_at,
    )?;
    if rec1.get(..4) != Some(MFT_MAGIC.as_slice()) {
        return Err(Error::Invalid("NTFS record 1 lacks FILE signature".into()));
    }
    unseal(&mut rec1, "MFT record 1 ($MFTMirr)")?;
    let attrs1 = parse_raw_attrs(&rec1)?;
    let data1 = attrs1
        .iter()
        .find(|a| a.ty == AT_DATA && a.name_len == 0 && a.nonres)
        .ok_or_else(|| Error::Invalid("NTFS $MFTMirr lacks non-resident $DATA".into()))?;
    let (mirr_runs, mirr_size) = parse_nr_runs(&data1.bytes)?;
    Ok((mft_runs, mirr_runs, mirr_size))
}

fn check_logfile_clean(
    geom: &BootGeometry,
    mft_runs: &[DataRun],
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> bool {
    let cluster = u64::from(geom.cluster_bytes);
    let rec_len = geom.mft_record_size as usize;
    let Ok(mut rec2) = read_stream(
        mft_runs,
        cluster,
        REC_LOGFILE * u64::from(geom.mft_record_size),
        rec_len,
        read_at,
    ) else {
        return false;
    };
    if rec2.get(..4) != Some(MFT_MAGIC.as_slice()) || unseal(&mut rec2, "$LogFile").is_err() {
        return false;
    }
    let Ok(attrs2) = parse_raw_attrs(&rec2) else {
        return false;
    };
    let Some(data2) = attrs2
        .iter()
        .find(|a| a.ty == AT_DATA && a.name_len == 0 && a.nonres)
    else {
        return false;
    };
    let Ok((runs2, size2)) = parse_nr_runs(&data2.bytes) else {
        return false;
    };
    if size2 < 8192 {
        return false;
    }
    let Ok(head) = read_stream(&runs2, cluster, 0, 4096, read_at) else {
        return false;
    };
    if head.iter().all(|&b| b == 0xFF) {
        return true;
    }
    let mut best: Option<(u64, bool)> = None;
    let mut page_off = 0u64;
    for _ in 0..2 {
        let Ok(probe) = read_stream(&runs2, cluster, page_off, 512, read_at) else {
            break;
        };
        if probe.get(..4) != Some(RSTR_MAGIC.as_slice()) {
            break;
        }
        let page_size = u64::from(g32(&probe, 0x10).unwrap_or(0));
        if !page_size.is_power_of_two()
            || !(512..=65_536).contains(&page_size)
            || page_off + page_size > size2
        {
            break;
        }
        let Ok(mut page) = read_stream(&runs2, cluster, page_off, page_size as usize, read_at)
        else {
            break;
        };
        if unseal(&mut page, "$LogFile restart").is_err() {
            break;
        }
        let ra = usize::from(g16(&page, 0x18).unwrap_or(0));
        let Some(lsn) = g64(&page, ra) else {
            break;
        };
        let in_use = g16(&page, ra + 0x0C).unwrap_or(0);
        let flags = g16(&page, ra + 0x0E).unwrap_or(0);
        let clean = flags & RESTART_VOLUME_IS_CLEAN != 0 || in_use == LOGFILE_NO_CLIENT;
        if best.is_none_or(|(b, _)| lsn >= b) {
            best = Some((lsn, clean));
        }
        page_off += page_size;
    }
    best.is_some_and(|(_, clean)| clean)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn encode_ntfs_label(label: &str) -> Result<(Vec<u8>, Option<String>)> {
    if label.chars().any(char::is_control) {
        return Err(Error::Usage(
            "NTFS volume label must not contain control characters".into(),
        ));
    }
    let units: Vec<u16> = label.encode_utf16().collect();
    if units.len() > MAX_LABEL_UNITS {
        return Err(Error::Usage(format!(
            "NTFS volume label '{}' is {} UTF-16 code units (maximum is {MAX_LABEL_UNITS})",
            label,
            units.len()
        )));
    }
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    let display = (!label.is_empty()).then(|| label.to_owned());
    Ok((bytes, display))
}

fn backup_vbr_offset(
    geom: &BootGeometry,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Option<u64> {
    let bps = u64::from(geom.bytes_per_sector);
    let candidate = geom.total_sectors.checked_mul(bps)?;
    let mut probe = vec![0u8; geom.bytes_per_sector as usize];
    for off in [candidate, region_len.checked_sub(bps)?] {
        if off > 0
            && off.checked_add(bps).is_some_and(|end| end <= region_len)
            && read_at(off, &mut probe).is_ok()
            && probe.get(OEM_OFFSET..OEM_OFFSET + 8) == Some(OEM_NTFS.as_slice())
            && g16(&probe, BOOT_SIGNATURE_OFFSET) == Some(BOOT_SIGNATURE)
        {
            return Some(off);
        }
    }
    None
}

pub(crate) fn probe(region_len: u64, read_at: &impl Fn(u64, &mut [u8]) -> Result<()>) -> bool {
    if region_len < 512 {
        return false;
    }
    let mut sec0 = [0u8; 512];
    read_at(0, &mut sec0).is_ok() && parse_boot_sector(&sec0).is_some()
}

pub(crate) fn inspect(
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<FsMetaInfo> {
    let mut sec0 = [0u8; 512];
    read_at(0, &mut sec0)?;
    if is_bitlocker(&sec0) {
        return Err(Error::Output(
            "BITLOCKER_ENCRYPTED: unlock BitLocker before inspecting NTFS metadata".into(),
        ));
    }
    let geom = parse_boot_sector(&sec0)
        .ok_or_else(|| Error::Invalid("invalid NTFS boot sector".into()))?;
    let (mft_runs, _, _) = load_mft_context(&geom, read_at)?;
    let cluster = u64::from(geom.cluster_bytes);
    let mut rec3 = read_stream(
        &mft_runs,
        cluster,
        REC_VOLUME * u64::from(geom.mft_record_size),
        geom.mft_record_size as usize,
        read_at,
    )?;
    if rec3.get(..4) != Some(MFT_MAGIC.as_slice()) {
        return Err(Error::Invalid(
            "NTFS $Volume record lacks FILE signature".into(),
        ));
    }
    unseal(&mut rec3, "$Volume (MFT record 3)")?;
    let attrs = parse_raw_attrs(&rec3)?;
    let label = attrs
        .iter()
        .find(|a| a.ty == AT_VOLUME_NAME && a.name_len == 0 && !a.nonres)
        .and_then(|a| attr_res_value(&a.bytes).ok())
        .map(decode_utf16le)
        .filter(|s| !s.is_empty());
    let (fs_version, dirty_flag) = attrs
        .iter()
        .find(|a| a.ty == AT_VOLUME_INFO && a.name_len == 0 && !a.nonres)
        .and_then(|a| attr_res_value(&a.bytes).ok())
        .filter(|v| v.len() >= VI_MIN_LEN)
        .map(|v| {
            (
                Some(format!("{}.{}", v[VI_MAJOR], v[VI_MINOR])),
                g16(v, VI_FLAGS).unwrap_or(0) & VOL_FLAG_DIRTY != 0,
            )
        })
        .unwrap_or((None, false));
    let log_clean = check_logfile_clean(&geom, &mft_runs, read_at);
    let dirty = dirty_flag || !log_clean;
    let dirty_reason = match (dirty_flag, log_clean) {
        (true, false) => Some("VOLUME_IS_DIRTY flag is set and $LogFile is not clean".into()),
        (true, true) => Some("VOLUME_IS_DIRTY flag (0x0001) is set in $Volume".into()),
        (false, false) => Some("NTFS $LogFile restart area is not clean".into()),
        (false, true) => None,
    };

    let mut warnings = Vec::new();
    if backup_vbr_offset(&geom, region_len, read_at).is_none() {
        warnings
            .push("NTFS_BACKUP_VBR_MISSING backup boot sector not found at end of volume".into());
    }

    Ok(FsMetaInfo {
        filesystem: "ntfs".into(),
        fs_version,
        label,
        uuid: Some(format_serial64(geom.volume_serial)),
        uuid_kind: Some("serial64".into()),
        dirty: Some(dirty),
        dirty_reason,
        max_label_len: Some(MAX_LABEL_UNITS),
        label_charset: Some("utf-16le (max 32)".into()),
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
    if is_bitlocker(&sec0) {
        return Err(Error::Output(
            "BITLOCKER_ENCRYPTED: unlock BitLocker before editing NTFS metadata".into(),
        ));
    }
    let geom = parse_boot_sector(&sec0)
        .ok_or_else(|| Error::Invalid("invalid NTFS boot sector".into()))?;
    let (mft_runs, mirr_runs, mirr_size) = load_mft_context(&geom, read_at)?;
    let cluster = u64::from(geom.cluster_bytes);
    let rec_len = geom.mft_record_size as usize;

    let mut edits = Vec::new();
    let mut patches = Vec::new();
    let mut warnings = Vec::new();

    let new_serial = match uuid {
        Some(u) if u.eq_ignore_ascii_case("random") => Some(random_u64()),
        Some(u) => Some(parse_hex_u64(u)?),
        None => None,
    };
    let new_label = match label {
        Some(s) => Some(encode_ntfs_label(s)?),
        None => None,
    };

    if let Some(serial) = new_serial {
        let bps = usize::from(geom.bytes_per_sector);
        let mut vbr_ranges = Vec::new();
        let mut primary = vec![0u8; bps];
        read_at(0, &mut primary)?;
        primary[BPB_VOLUME_SERIAL..BPB_VOLUME_SERIAL + 8].copy_from_slice(&serial.to_le_bytes());
        let p_lbl = "NTFS primary VBR (volume serial)".to_owned();
        patches.push(Patch {
            offset: region_start,
            bytes: primary,
            label: p_lbl.clone(),
        });
        vbr_ranges.push((region_start, bps as u64, p_lbl));

        if let Some(bkp_rel) = backup_vbr_offset(&geom, region_len, read_at) {
            let mut bkp = vec![0u8; bps];
            read_at(bkp_rel, &mut bkp)?;
            bkp[BPB_VOLUME_SERIAL..BPB_VOLUME_SERIAL + 8].copy_from_slice(&serial.to_le_bytes());
            let abs = region_start + bkp_rel;
            let b_lbl = "NTFS backup VBR (volume serial)".to_owned();
            patches.push(Patch {
                offset: abs,
                bytes: bkp,
                label: b_lbl.clone(),
            });
            vbr_ranges.push((abs, bps as u64, b_lbl));
        } else {
            warnings.push("Backup NTFS VBR not found; updated primary VBR only.".into());
        }

        edits.push(FieldEdit {
            field: "uuid".into(),
            before: Some(format_serial64(geom.volume_serial)),
            after: Some(format_serial64(serial)),
            ranges: vbr_ranges,
        });
    }

    if new_label.is_some() || clear_dirty {
        if clear_dirty && !check_logfile_clean(&geom, &mft_runs, read_at) {
            return Err(Error::Output(
                "DIRTY_FILESYSTEM: NTFS $LogFile restart area is not clean; boot Windows or run chkdsk instead of clearing dirty flag".into(),
            ));
        }

        let mut rec3 = read_stream(
            &mft_runs,
            cluster,
            REC_VOLUME * u64::from(geom.mft_record_size),
            rec_len,
            read_at,
        )?;
        if rec3.get(..4) != Some(MFT_MAGIC.as_slice()) {
            return Err(Error::Invalid(
                "NTFS $Volume record lacks FILE signature".into(),
            ));
        }
        unseal(&mut rec3, "$Volume (MFT record 3)")?;
        let mut attrs = parse_raw_attrs(&rec3)?;
        let old_label = attrs
            .iter()
            .find(|a| a.ty == AT_VOLUME_NAME && a.name_len == 0 && !a.nonres)
            .and_then(|a| attr_res_value(&a.bytes).ok())
            .map(decode_utf16le)
            .filter(|s| !s.is_empty());
        let old_dirty = attrs
            .iter()
            .find(|a| a.ty == AT_VOLUME_INFO && a.name_len == 0 && !a.nonres)
            .and_then(|a| attr_res_value(&a.bytes).ok())
            .filter(|v| v.len() >= VI_MIN_LEN)
            .is_some_and(|v| g16(v, VI_FLAGS).unwrap_or(0) & VOL_FLAG_DIRTY != 0);

        let mut next_id = g16(&rec3, REC_NEXT_ATTR_ID).unwrap_or(1);
        for a in &attrs {
            next_id = next_id.max(a.id.saturating_add(1));
        }

        if let Some((ref label_bytes, _)) = new_label {
            if let Some(existing) = attrs
                .iter_mut()
                .find(|a| a.ty == AT_VOLUME_NAME && a.name_len == 0)
            {
                if existing.nonres {
                    return Err(Error::Output(
                        "UNSUPPORTED_FEATURE: non-resident NTFS $VOLUME_NAME is not supported"
                            .into(),
                    ));
                }
                existing.bytes = build_res_attr(AT_VOLUME_NAME, existing.id, label_bytes);
            } else {
                let id = next_id;
                next_id = next_id.saturating_add(1);
                let new_attr = RawAttr {
                    ty: AT_VOLUME_NAME,
                    id,
                    nonres: false,
                    name_len: 0,
                    bytes: build_res_attr(AT_VOLUME_NAME, id, label_bytes),
                };
                let insert_pos = attrs
                    .iter()
                    .position(|a| a.ty > AT_VOLUME_NAME)
                    .unwrap_or(attrs.len());
                attrs.insert(insert_pos, new_attr);
            }
        }

        if clear_dirty {
            let vi = attrs
                .iter_mut()
                .find(|a| a.ty == AT_VOLUME_INFO && a.name_len == 0 && !a.nonres)
                .ok_or_else(|| {
                    Error::Invalid("NTFS $Volume lacks resident $VOLUME_INFORMATION".into())
                })?;
            let voff = usize::from(g16(&vi.bytes, ATTR_RES_VALUE_OFFSET).unwrap_or(0));
            let vlen = g32(&vi.bytes, ATTR_RES_VALUE_LEN).unwrap_or(0) as usize;
            if vlen < VI_MIN_LEN || voff + vlen > vi.bytes.len() {
                return Err(Error::Invalid(
                    "NTFS $VOLUME_INFORMATION is truncated".into(),
                ));
            }
            let flags_off = voff + VI_FLAGS;
            let flags = g16(&vi.bytes, flags_off).unwrap_or(0) & !VOL_FLAG_DIRTY;
            p16(&mut vi.bytes, flags_off, flags);
        }

        let first_attr = usize::from(g16(&rec3, REC_FIRST_ATTR).unwrap_or(0));
        let bytes_alloc =
            (g32(&rec3, REC_BYTES_ALLOC).unwrap_or(rec_len as u32) as usize).min(rec_len);
        let attrs_total: usize = attrs.iter().map(|a| a.bytes.len()).sum();
        let bytes_used = first_attr + attrs_total + 8;
        if bytes_used > bytes_alloc {
            return Err(Error::Output(format!(
                "INSUFFICIENT_SPACE: updated $Volume record ({bytes_used} bytes) exceeds allocated size ({bytes_alloc} bytes)"
            )));
        }

        let mut cursor = first_attr;
        for a in &attrs {
            rec3[cursor..cursor + a.bytes.len()].copy_from_slice(&a.bytes);
            cursor += a.bytes.len();
        }
        rec3[cursor..cursor + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        rec3[cursor + 4..bytes_alloc].fill(0);
        p32(&mut rec3, REC_BYTES_USED, bytes_used as u32);
        p16(&mut rec3, REC_NEXT_ATTR_ID, next_id);
        seal(&mut rec3)?;

        let mut rec_ranges = Vec::new();
        for (phys, take, src) in map_stream_offset(
            &mft_runs,
            cluster,
            REC_VOLUME * u64::from(geom.mft_record_size),
            rec_len as u64,
        )? {
            let abs = region_start + phys;
            let lbl = "NTFS $MFT record 3 ($Volume)".to_owned();
            patches.push(Patch {
                offset: abs,
                bytes: rec3[src..src + take as usize].to_vec(),
                label: lbl.clone(),
            });
            rec_ranges.push((abs, take, lbl));
        }

        let mirr_off = REC_VOLUME * u64::from(geom.mft_record_size);
        if mirr_off + rec_len as u64 <= mirr_size {
            for (phys, take, src) in
                map_stream_offset(&mirr_runs, cluster, mirr_off, rec_len as u64)?
            {
                let abs = region_start + phys;
                let lbl = "NTFS $MFTMirr record 3 ($Volume mirror)".to_owned();
                patches.push(Patch {
                    offset: abs,
                    bytes: rec3[src..src + take as usize].to_vec(),
                    label: lbl.clone(),
                });
                rec_ranges.push((abs, take, lbl));
            }
        } else {
            warnings
                .push("$MFTMirr covers fewer than 4 records; updated $MFT record 3 only.".into());
        }

        if let Some((_, display)) = new_label {
            edits.push(FieldEdit {
                field: "label".into(),
                before: old_label,
                after: display,
                ranges: rec_ranges.clone(),
            });
        }
        if clear_dirty {
            edits.push(FieldEdit {
                field: "dirty".into(),
                before: Some(old_dirty.to_string()),
                after: Some("false".into()),
                ranges: rec_ranges,
            });
        }
    }

    let _ = g8(&sec0, 0);
    Ok(("ntfs".into(), edits, patches, warnings))
}
