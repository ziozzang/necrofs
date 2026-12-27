//! XFS (v4 and v5 CRC32C) volume metadata inspection and safe mount-free editing.
//!
//! Strictly follows the public *XFS Algorithms & Data Structures* specification:
//! - Primary superblock at offset `0`; AG backup superblocks at `agno * agblocks * blocksize`.
//! - `sb_uuid` at `0x20` (16 bytes); `sb_fname` at `0x6C` (12 bytes, NUL-padded).
//! - v5 `sb_features_incompat` at `0xD8` (BE `u32`), `sb_crc` at `0xE0` (LE `u32` CRC32C),
//!   `sb_meta_uuid` at `0xF8` (16 bytes).
//! - When changing `sb_uuid` on v5 without `SB_FEAT_INCOMPAT_META_UUID`, the old `sb_uuid` is
//!   copied into `sb_meta_uuid` and `SB_FEAT_INCOMPAT_META_UUID` is enabled so all existing
//!   AGF/AGI/inode/B+tree metadata UUID stamps remain 100% valid.

use super::{
    EditPlan, FieldEdit, FsMetaInfo, Patch, format_uuid_rfc4122, parse_uuid_rfc4122,
    random_uuid_rfc4122,
};
use crate::error::{Error, Result};
use crate::fs_xfs::{self, Superblock, crc32c, layout as L};

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(off..)?.first_chunk()?))
}
fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(off..)?.first_chunk()?))
}

fn read_primary_raw(
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<(Superblock, Vec<u8>)> {
    let peek_len = usize::try_from(region_len.min(512)).unwrap_or(512);
    if peek_len < L::SB_MIN_SIZE_V4 {
        return Err(Error::Invalid("region too small for XFS superblock".into()));
    }
    let mut peek = vec![0u8; peek_len];
    read_at(0, &mut peek)?;
    let sectsize = be16(&peek, L::SB_SECTSIZE)
        .filter(|&s| (L::MIN_SECTOR_SIZE..=L::MAX_SECTOR_SIZE).contains(&s) && s.is_power_of_two())
        .unwrap_or(512);
    let read_len = usize::from(sectsize).min(usize::try_from(region_len).unwrap_or(0));
    let mut buf = vec![0u8; read_len];
    read_at(0, &mut buf)?;
    let sb = Superblock::parse(&buf, region_len)?;
    Ok((sb, buf))
}

fn stamp_v5_crc(buf: &mut [u8]) -> Result<()> {
    let crc = crc32c(buf, L::SB_CRC)
        .ok_or_else(|| Error::Invalid("XFS superblock buffer too small for CRC32C".into()))?;
    buf[L::SB_CRC..L::SB_CRC + 4].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

pub(crate) fn probe(region_len: u64, read_at: &impl Fn(u64, &mut [u8]) -> Result<()>) -> bool {
    let peek_len = usize::try_from(region_len.min(512)).unwrap_or(512);
    if peek_len < L::SB_MIN_SIZE_V4 {
        return false;
    }
    let mut head = vec![0u8; peek_len];
    read_at(0, &mut head).is_ok() && fs_xfs::probe(&head).is_some()
}

pub(crate) fn inspect(
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<FsMetaInfo> {
    let (sb, _) = read_primary_raw(region_len, read_at)?;
    let mut warnings = Vec::new();
    if sb.crc_ok == Some(false) {
        warnings.push("XFS_SB_CHECKSUM_BAD primary v5 superblock CRC32C mismatch".into());
    }
    if sb.is_v5() && sb.features_incompat & L::SB_FEAT_INCOMPAT_META_UUID != 0 {
        warnings.push("XFS_META_UUID_ACTIVE metadata UUID is decoupled from sb_uuid".into());
    }
    let dirty = sb.needs_repair() || sb.inprogress != 0;
    let dirty_reason = if sb.needs_repair() {
        Some("SB_FEAT_INCOMPAT_NEEDSREPAIR flag is set".into())
    } else if sb.inprogress != 0 {
        Some("sb_inprogress is non-zero".into())
    } else {
        None
    };

    Ok(FsMetaInfo {
        filesystem: "xfs".into(),
        fs_version: Some(format!("v{}", sb.version)),
        label: sb.label.clone(),
        uuid: Some(sb.uuid_text.clone()),
        uuid_kind: Some("uuid".into()),
        dirty: Some(dirty),
        dirty_reason,
        max_label_len: Some(L::SB_FNAME_LEN),
        label_charset: Some("utf-8 bytes (max 12)".into()),
        warnings,
        editable_fields: vec!["label".into(), "uuid".into()],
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
    if clear_dirty {
        return Err(Error::Output(
            "UNSUPPORTED_FEATURE: XFS dirty/NEEDSREPAIR clearing is not supported offline; run xfs_repair".into(),
        ));
    }
    let (sb, primary_buf) = read_primary_raw(region_len, read_at)?;
    let sectsize = usize::from(sb.sectsize);
    let mut warnings = Vec::new();
    let mut edits = Vec::new();
    let mut patches = Vec::new();

    let new_label = match label {
        Some(name) => {
            if name.contains('\0') {
                return Err(Error::Usage(
                    "XFS volume label must not contain NUL bytes".into(),
                ));
            }
            if name.len() > L::SB_FNAME_LEN {
                return Err(Error::Usage(format!(
                    "XFS volume label '{}' is {} bytes (maximum is {} bytes)",
                    name,
                    name.len(),
                    L::SB_FNAME_LEN
                )));
            }
            let mut raw = [0u8; L::SB_FNAME_LEN];
            raw[..name.len()].copy_from_slice(name.as_bytes());
            Some((name.to_owned(), raw))
        }
        None => None,
    };

    let new_uuid = match uuid {
        Some(u) if u.eq_ignore_ascii_case("random") => Some(random_uuid_rfc4122()),
        Some(u) => Some(parse_uuid_rfc4122(u)?),
        None => None,
    };

    let set_meta_uuid = sb.is_v5()
        && new_uuid.is_some()
        && (sb.features_incompat & L::SB_FEAT_INCOMPAT_META_UUID == 0);
    if set_meta_uuid {
        warnings.push(
            "Enabled SB_FEAT_INCOMPAT_META_UUID and preserved original UUID in sb_meta_uuid so all v5 metadata checksums and UUID stamps remain valid.".into(),
        );
    }

    let apply = |buf: &mut [u8]| -> Result<()> {
        if let Some((_, raw_lbl)) = &new_label {
            buf[L::SB_FNAME..L::SB_FNAME + L::SB_FNAME_LEN].copy_from_slice(raw_lbl);
        }
        if let Some(u) = new_uuid {
            if set_meta_uuid {
                let old_u: [u8; 16] = buf[L::SB_UUID..L::SB_UUID + 16]
                    .try_into()
                    .map_err(|_| Error::Invalid("truncated XFS sb_uuid".into()))?;
                buf[L::SB_META_UUID..L::SB_META_UUID + 16].copy_from_slice(&old_u);
                let incompat =
                    be32(buf, L::SB_FEATURES_INCOMPAT).unwrap_or(0) | L::SB_FEAT_INCOMPAT_META_UUID;
                buf[L::SB_FEATURES_INCOMPAT..L::SB_FEATURES_INCOMPAT + 4]
                    .copy_from_slice(&incompat.to_be_bytes());
            }
            buf[L::SB_UUID..L::SB_UUID + 16].copy_from_slice(&u);
        }
        if sb.is_v5() {
            stamp_v5_crc(buf)?;
        }
        Ok(())
    };

    let mut sb_ranges = Vec::new();
    let mut new_primary = primary_buf;
    apply(&mut new_primary)?;
    let p_lbl = "XFS primary superblock (AG 0)".to_owned();
    patches.push(Patch {
        offset: region_start,
        bytes: new_primary,
        label: p_lbl.clone(),
    });
    sb_ranges.push((region_start, sectsize as u64, p_lbl));

    for agno in 1..sb.agcount {
        let Some(rel_off) = sb.ag_offset(agno) else {
            break;
        };
        if rel_off.saturating_add(sectsize as u64) > region_len {
            warnings.push(format!(
                "Skipped out-of-bounds backup XFS superblock in AG {agno}"
            ));
            break;
        }
        let mut bbuf = vec![0u8; sectsize];
        if read_at(rel_off, &mut bbuf).is_err() {
            warnings.push(format!(
                "Skipped unreadable backup XFS superblock in AG {agno}"
            ));
            continue;
        }
        if be32(&bbuf, L::SB_MAGICNUM) != Some(L::SB_MAGIC) {
            warnings.push(format!(
                "Skipped backup XFS superblock in AG {agno} (missing XFSB magic)"
            ));
            continue;
        }
        apply(&mut bbuf)?;
        let abs = region_start + rel_off;
        let lbl = format!("XFS backup superblock (AG {agno})");
        patches.push(Patch {
            offset: abs,
            bytes: bbuf,
            label: lbl.clone(),
        });
        sb_ranges.push((abs, sectsize as u64, lbl));
    }

    if let Some((name, _)) = new_label {
        edits.push(FieldEdit {
            field: "label".into(),
            before: sb.label.clone(),
            after: (!name.is_empty()).then_some(name),
            ranges: sb_ranges.clone(),
        });
    }
    if let Some(u) = new_uuid {
        edits.push(FieldEdit {
            field: "uuid".into(),
            before: Some(format_uuid_rfc4122(&sb.uuid)),
            after: Some(format_uuid_rfc4122(&u)),
            ranges: sb_ranges,
        });
    }

    Ok(("xfs".into(), edits, patches, warnings))
}
