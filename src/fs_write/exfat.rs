//! Pure-Rust mount-free writer for exFAT volumes (`put`, `mkdir`, `rm`).
//!
//! Built from the public Microsoft exFAT file system specification.
//! Prefers contiguous `NoFatChain` allocation and falls back cleanly to FAT-chained allocation
//! when free space is fragmented. Updates Allocation Bitmap, FAT, Up-case `NameHash`, 16-bit
//! `SetChecksum`, `PercentInUse`, and main/backup boot checksums.

use super::{FsOp, FsWritePlan, format_fs_path};
use crate::error::{Error, Result};
use crate::fs_fat::{
    exfat::{Upcase, set_checksum},
    layout::*,
};
use crate::part_resize::{
    SliceIo, le16, le32, le64, put_le16, put_le32, put_le64, read_stream_slice, write_stream_slice,
};
use chrono::{Datelike, Timelike, Utc};
use std::collections::HashSet;
use std::path::Path;

const EXFAT_EOC: u32 = 0xffff_ffff;
const EXFAT_DIRTY_FLAG: u16 = 0x0002;
const EX_ATTR_DIR: u16 = 0x0010;
const EX_ATTR_ARCHIVE: u16 = 0x0020;
const EX_ALLOC_POSSIBLE: u8 = 0x01;
const EX_UTC_VALID: u8 = 0x80;

fn boot_checksum(region: &[u8], sector: usize) -> u32 {
    let mut sum = 0u32;
    let end = sector.saturating_mul(EXFAT_CHECKSUMMED_SECTORS as usize);
    for (i, &b) in region.iter().take(end).enumerate() {
        if i == EXFAT_VOLUME_FLAGS || i == EXFAT_VOLUME_FLAGS + 1 || i == EXFAT_PERCENT_IN_USE {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

fn boot_region_valid(region: &[u8], sector: usize) -> bool {
    let sum = boot_checksum(region, sector);
    let start = sector.saturating_mul(11);
    match region.get(start..start.saturating_add(sector)) {
        Some(s) if !s.is_empty() && s.len().is_multiple_of(4) => s
            .as_chunks::<4>()
            .0
            .iter()
            .all(|c| u32::from_le_bytes(*c) == sum),
        _ => false,
    }
}

fn fill_boot_checksum_sector(region: &mut [u8], sector: usize) {
    let sum = boot_checksum(region, sector);
    let start = sector.saturating_mul(11);
    if let Some(dst) = region.get_mut(start..start.saturating_add(sector)) {
        for chunk in dst.as_chunks_mut::<4>().0 {
            *chunk = sum.to_le_bytes();
        }
    }
}

#[derive(Clone)]
struct Boot {
    bps: u64,
    cluster_bytes: u64,
    fat_offset: u64,
    fat_length: u64,
    heap_offset: u64,
    clusters: u32,
    root_cluster: u32,
    active_fat: u8,
    main_region: Vec<u8>,
}

impl Boot {
    fn heap_bytes(&self) -> u64 {
        self.heap_offset.saturating_mul(self.bps)
    }

    fn active_fat_bytes_offset(&self) -> Result<u64> {
        u64::from(self.active_fat)
            .checked_mul(self.fat_length)
            .and_then(|s| s.checked_add(self.fat_offset))
            .and_then(|s| s.checked_mul(self.bps))
            .ok_or_else(|| Error::Invalid("exFAT FAT offset overflow".into()))
    }

    fn cluster_offset(&self, cluster: u32) -> Result<u64> {
        if cluster < 2 || u64::from(cluster) >= u64::from(self.clusters) + 2 {
            return Err(Error::Invalid(format!(
                "exFAT cluster {cluster} out of bounds (2..{})",
                u64::from(self.clusters) + 2
            )));
        }
        u64::from(cluster - 2)
            .checked_mul(self.cluster_bytes)
            .and_then(|o| o.checked_add(self.heap_bytes()))
            .ok_or_else(|| Error::Invalid("exFAT cluster offset overflow".into()))
    }
}

fn read_boot(io: &mut SliceIo, slice_len: u64) -> Result<Boot> {
    if slice_len < 512 {
        return Err(Error::Invalid("volume smaller than 512 bytes".into()));
    }
    let head = io.read_vec(0, 512)?;
    if head.get(..3) != Some(&[0xeb, 0x76, 0x90])
        || head.get(EXFAT_NAME..EXFAT_NAME + 8) != Some(b"EXFAT   ")
        || head.get(SIGNATURE..SIGNATURE + 2) != Some(&[0x55, 0xaa])
    {
        return Err(Error::Invalid("not a valid exFAT boot sector".into()));
    }
    if head
        .get(EXFAT_MUST_BE_ZERO..EXFAT_MUST_BE_ZERO + 53)
        .is_none_or(|s| s.iter().any(|&b| b != 0))
    {
        return Err(Error::Invalid("exFAT MustBeZero region is non-zero".into()));
    }
    let sector_shift = u32::from(head.get(EXFAT_SECTOR_SHIFT).copied().unwrap_or(0));
    let cluster_shift = u32::from(head.get(EXFAT_CLUSTER_SHIFT).copied().unwrap_or(0));
    if !(9..=12).contains(&sector_shift) || sector_shift + cluster_shift > 25 {
        return Err(Error::Invalid("invalid exFAT sector/cluster shift".into()));
    }
    let bps = 1u64 << sector_shift;
    let spc = 1u64 << cluster_shift;
    let cluster_bytes = bps.saturating_mul(spc);
    let region_bytes = (EXFAT_BACKUP_REGION * bps) as usize;
    let main_region = io.read_vec(0, region_bytes)?;
    if !boot_region_valid(&main_region, bps as usize) {
        return Err(Error::Invalid(
            "EXFAT_BOOT_CHECKSUM_BAD: main exFAT boot region checksum is invalid".into(),
        ));
    }
    let flags = le16(&main_region, EXFAT_VOLUME_FLAGS).unwrap_or(0);
    if flags & EXFAT_DIRTY_FLAG != 0 {
        return Err(Error::Invalid(
            "DIRTY_FILESYSTEM: exFAT VolumeDirty flag is set; run fsck.exfat first".into(),
        ));
    }
    let volume_length = le64(&main_region, EXFAT_VOLUME_LENGTH).unwrap_or(0);
    let fat_offset = u64::from(le32(&main_region, EXFAT_FAT_OFFSET).unwrap_or(0));
    let fat_length = u64::from(le32(&main_region, EXFAT_FAT_LENGTH).unwrap_or(0));
    let heap_offset = u64::from(le32(&main_region, EXFAT_HEAP_OFFSET).unwrap_or(0));
    let clusters = le32(&main_region, EXFAT_CLUSTER_COUNT).unwrap_or(0);
    let root_cluster = le32(&main_region, EXFAT_ROOT_CLUSTER).unwrap_or(0);
    let num_fats = main_region.get(EXFAT_NUMBER_OF_FATS).copied().unwrap_or(0);
    if fat_offset < 24
        || !(1..=2).contains(&num_fats)
        || clusters == 0
        || root_cluster < 2
        || u64::from(root_cluster) >= u64::from(clusters) + 2
    {
        return Err(Error::Invalid("invalid exFAT geometry".into()));
    }
    let vol_bytes = volume_length
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("exFAT volume size overflow".into()))?;
    if vol_bytes > slice_len {
        return Err(Error::Invalid("exFAT volume exceeds slice length".into()));
    }
    let fat_bytes = fat_length.saturating_mul(bps);
    if fat_bytes / 4 < u64::from(clusters) + 2 {
        return Err(Error::Invalid(
            "exFAT FAT smaller than cluster count".into(),
        ));
    }
    let active_fat = if num_fats == 2 { (flags & 1) as u8 } else { 0 };
    Ok(Boot {
        bps,
        cluster_bytes,
        fat_offset,
        fat_length,
        heap_offset,
        clusters,
        root_cluster,
        active_fat,
        main_region,
    })
}

fn load_fat(io: &mut SliceIo, boot: &Boot) -> Result<Vec<u32>> {
    let entries = boot.clusters as usize + 2;
    let off = boot.active_fat_bytes_offset()?;
    let raw = io.read_vec(off, entries * 4)?;
    Ok(raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect())
}

fn write_fat_entry(io: &mut SliceIo, boot: &Boot, cluster: u32, val: u32) -> Result<()> {
    let off = boot.active_fat_bytes_offset()? + u64::from(cluster) * 4;
    io.write_at(off, &val.to_le_bytes())
}

fn stream_clusters(
    boot: &Boot,
    fat: &[u32],
    first: u32,
    data_len: u64,
    no_fat_chain: bool,
) -> Result<Vec<u32>> {
    if first == 0 || data_len == 0 {
        return Ok(Vec::new());
    }
    let need = data_len.div_ceil(boot.cluster_bytes) as usize;
    let limit = boot.clusters + 2;
    if no_fat_chain {
        let mut out = Vec::with_capacity(need);
        for i in 0..need {
            let c = first
                .checked_add(i as u32)
                .ok_or_else(|| Error::Invalid("exFAT cluster overflow".into()))?;
            if c < 2 || c >= limit {
                return Err(Error::Invalid("exFAT NoFatChain out of range".into()));
            }
            out.push(c);
        }
        return Ok(out);
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = first;
    loop {
        if cur < 2 || cur >= limit {
            return Err(Error::Invalid("exFAT FAT cluster out of range".into()));
        }
        if !seen.insert(cur) {
            return Err(Error::Invalid("cycle detected in exFAT FAT chain".into()));
        }
        out.push(cur);
        if out.len() > boot.clusters as usize {
            return Err(Error::Invalid("exFAT FAT chain too long".into()));
        }
        let next = fat.get(cur as usize).copied().unwrap_or(0);
        if next >= 0xffff_fff8 {
            break;
        }
        if next < 2 || next == EXFAT_BAD {
            return Err(Error::Invalid("broken exFAT FAT chain".into()));
        }
        cur = next;
    }
    Ok(out)
}

#[derive(Clone)]
struct DirSetEntry {
    start_slot: usize,
    slot_count: usize,
    name_units: Vec<u16>,
    attrs: u16,
    first_cluster: u32,
    data_length: u64,
    no_fat_chain: bool,
    raw: Vec<u8>,
}

struct RootMeta {
    bitmap_clusters: Vec<u32>,
    bitmap_len: u64,
    upcase: Upcase,
}

struct ParsedDir {
    entries: Vec<DirSetEntry>,
    bitmap: Option<(u32, u64, u8)>,
    upcase: Option<(u32, u64, u8)>,
}

fn parse_entries(buf: &[u8]) -> ParsedDir {
    let mut out = Vec::new();
    let mut bitmap = None;
    let mut upcase = None;
    let count = buf.len() / DIR_ENTRY;
    let mut i = 0usize;
    while i < count {
        let e = &buf[i * DIR_ENTRY..(i + 1) * DIR_ENTRY];
        let kind = e[EX_TYPE];
        if kind == 0x00 {
            break;
        }
        match kind {
            EX_BITMAP => {
                if bitmap.is_none() {
                    bitmap = Some((
                        le32(e, EX_FIRST_CLUSTER).unwrap_or(0),
                        le64(e, EX_DATA_LENGTH).unwrap_or(0),
                        e[EX_FLAGS],
                    ));
                }
                i += 1;
            }
            EX_UPCASE => {
                upcase = Some((
                    le32(e, EX_FIRST_CLUSTER).unwrap_or(0),
                    le64(e, EX_DATA_LENGTH).unwrap_or(0),
                    e[EX_FLAGS],
                ));
                i += 1;
            }
            EX_FILE => {
                let secondary = usize::from(e[EX_SECONDARY_COUNT]);
                if !(2..=18).contains(&secondary) || i + secondary >= count {
                    i += 1;
                    continue;
                }
                let raw = buf[i * DIR_ENTRY..(i + 1 + secondary) * DIR_ENTRY].to_vec();
                let stream = &raw[DIR_ENTRY..2 * DIR_ENTRY];
                if stream[EX_TYPE] != EX_STREAM {
                    i += 1;
                    continue;
                }
                let name_len = usize::from(stream[EX_NAME_LENGTH]);
                let name_entries = name_len.div_ceil(EX_NAME_PER_ENTRY);
                if name_len == 0 || name_entries + 1 > secondary {
                    i += 1;
                    continue;
                }
                let mut units = Vec::with_capacity(name_len);
                let mut valid = true;
                for k in 0..name_entries {
                    let ne = &raw[(2 + k) * DIR_ENTRY..(3 + k) * DIR_ENTRY];
                    if ne[EX_TYPE] != EX_NAME {
                        valid = false;
                        break;
                    }
                    for c in 0..EX_NAME_PER_ENTRY {
                        if units.len() < name_len {
                            units.push(le16(ne, EX_NAME_CHARS + 2 * c).unwrap_or(0));
                        }
                    }
                }
                if !valid {
                    i += 1;
                    continue;
                }
                let flags = stream[EX_FLAGS];
                out.push(DirSetEntry {
                    start_slot: i,
                    slot_count: 1 + secondary,
                    name_units: units,
                    attrs: le16(e, EX_ATTRIBUTES).unwrap_or(0),
                    first_cluster: le32(stream, EX_FIRST_CLUSTER).unwrap_or(0),
                    data_length: le64(stream, EX_DATA_LENGTH).unwrap_or(0),
                    no_fat_chain: flags & EX_NO_FAT_CHAIN != 0,
                    raw,
                });
                i += 1 + secondary;
            }
            _ => i += 1,
        }
    }
    ParsedDir {
        entries: out,
        bitmap,
        upcase,
    }
}

fn load_root_meta(
    io: &mut SliceIo,
    boot: &Boot,
    fat: &[u32],
) -> Result<(Vec<u32>, Vec<u8>, RootMeta)> {
    let root_clusters = stream_clusters(boot, fat, boot.root_cluster, boot.cluster_bytes, false)?;
    // Walk full root chain regardless of initial estimate.
    let root_clusters = if root_clusters.is_empty() {
        vec![boot.root_cluster]
    } else {
        root_clusters
    };
    let root_len = root_clusters.len() * boot.cluster_bytes as usize;
    let root_buf = read_stream_slice(
        io,
        boot.heap_bytes(),
        boot.cluster_bytes,
        &root_clusters,
        0,
        root_len,
    )?;
    let parsed = parse_entries(&root_buf);
    let (bm_first, bm_len, bm_flags) = parsed
        .bitmap
        .ok_or_else(|| Error::Invalid("exFAT allocation bitmap entry missing".into()))?;
    let up_opt = parsed.upcase;
    let expected_bm = u64::from(boot.clusters).div_ceil(8);
    if bm_len < expected_bm {
        return Err(Error::Invalid(
            "exFAT allocation bitmap shorter than cluster count".into(),
        ));
    }
    let bitmap_clusters =
        stream_clusters(boot, fat, bm_first, bm_len, bm_flags & EX_NO_FAT_CHAIN != 0)?;
    let upcase = match up_opt {
        Some((uf, ul, uflags)) if uf >= 2 && ul > 0 && ul <= (1 << 20) => {
            let uclusters = stream_clusters(boot, fat, uf, ul, uflags & EX_NO_FAT_CHAIN != 0)?;
            let raw = read_stream_slice(
                io,
                boot.heap_bytes(),
                boot.cluster_bytes,
                &uclusters,
                0,
                ul as usize,
            )?;
            Upcase::decode(&raw)
        }
        _ => Upcase::ascii(),
    };
    Ok((
        root_clusters,
        root_buf,
        RootMeta {
            bitmap_clusters,
            bitmap_len: bm_len,
            upcase,
        },
    ))
}

fn bitmap_get(bm: &[u8], cluster: u32) -> bool {
    let idx = (cluster - 2) as usize;
    bm.get(idx / 8)
        .is_some_and(|&b| (b & (1 << (idx % 8))) != 0)
}

fn bitmap_set(bm: &mut [u8], cluster: u32, used: bool) {
    let idx = (cluster - 2) as usize;
    if let Some(b) = bm.get_mut(idx / 8) {
        let mask = 1u8 << (idx % 8);
        if used {
            *b |= mask;
        } else {
            *b &= !mask;
        }
    }
}

fn count_used_clusters(bm: &[u8], clusters: u32) -> u32 {
    let mut used = 0u32;
    for c in 2..clusters + 2 {
        if bitmap_get(bm, c) {
            used += 1;
        }
    }
    used
}

fn alloc_clusters(
    boot: &Boot,
    bm: &mut [u8],
    fat: &mut [u32],
    need: usize,
) -> Result<(Vec<u32>, bool)> {
    if need == 0 {
        return Ok((Vec::new(), false));
    }
    let total = boot.clusters as usize;
    if need > total {
        return Err(Error::Invalid(format!(
            "INSUFFICIENT_SPACE: need {need} exFAT clusters, volume only has {total}"
        )));
    }
    // 1. Prefer a single contiguous run (NoFatChain).
    let mut run_start = 2u32;
    let mut run_len = 0usize;
    for c in 2..boot.clusters + 2 {
        if !bitmap_get(bm, c) {
            if run_len == 0 {
                run_start = c;
            }
            run_len += 1;
            if run_len == need {
                let clusters: Vec<u32> = (run_start..run_start + need as u32).collect();
                for &cl in &clusters {
                    bitmap_set(bm, cl, true);
                }
                return Ok((clusters, true));
            }
        } else {
            run_len = 0;
        }
    }
    // 2. Fall back to fragmented FAT-chained allocation.
    let mut picked = Vec::with_capacity(need);
    for c in 2..boot.clusters + 2 {
        if !bitmap_get(bm, c) {
            picked.push(c);
            if picked.len() == need {
                break;
            }
        }
    }
    if picked.len() < need {
        return Err(Error::Invalid(format!(
            "INSUFFICIENT_SPACE: need {need} free exFAT cluster(s), found only {}",
            picked.len()
        )));
    }
    for (i, &c) in picked.iter().enumerate() {
        bitmap_set(bm, c, true);
        let next = if i + 1 < picked.len() {
            picked[i + 1]
        } else {
            EXFAT_EOC
        };
        fat[c as usize] = next;
    }
    Ok((picked, false))
}

fn free_clusters(bm: &mut [u8], fat: &mut [u32], clusters: &[u32], no_fat_chain: bool) {
    for &c in clusters {
        bitmap_set(bm, c, false);
        if !no_fat_chain {
            fat[c as usize] = 0;
        }
    }
}

fn exfat_now() -> (u32, u8, u8) {
    let now = Utc::now();
    let year = now.year().clamp(1980, 2107) as u32;
    let stamp = ((year - 1980) << 25)
        | (now.month() << 21)
        | (now.day() << 16)
        | (now.hour() << 11)
        | (now.minute() << 5)
        | (now.second() / 2);
    let ten_ms = ((now.second() % 2) * 100) as u8;
    (stamp, ten_ms, EX_UTC_VALID)
}

fn validate_exfat_name(name: &str) -> Result<Vec<u16>> {
    if name.is_empty() {
        return Err(Error::Usage("filename cannot be empty".into()));
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.len() > 255 {
        return Err(Error::Usage(
            "exFAT filename exceeds 255 UTF-16 units".into(),
        ));
    }
    for ch in name.chars() {
        if matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control() {
            return Err(Error::Usage(format!(
                "exFAT filename '{name}' contains forbidden character {ch:?}"
            )));
        }
    }
    Ok(units)
}

fn build_entry_set(
    upcase: &Upcase,
    name_units: &[u16],
    attrs: u16,
    first_cluster: u32,
    data_length: u64,
    no_fat_chain: bool,
) -> Result<Vec<u8>> {
    let name_entries = name_units.len().div_ceil(EX_NAME_PER_ENTRY);
    let secondary = 1 + name_entries;
    let mut raw = vec![0u8; (1 + secondary) * DIR_ENTRY];
    let (stamp, ten_ms, utc) = exfat_now();

    // 0x85 File entry
    raw[EX_TYPE] = EX_FILE;
    raw[EX_SECONDARY_COUNT] = secondary as u8;
    put_le16(&mut raw, EX_ATTRIBUTES, attrs)?;
    put_le32(&mut raw, 8, stamp)?;
    put_le32(&mut raw, EX_MODIFIED, stamp)?;
    put_le32(&mut raw, 16, stamp)?;
    raw[20] = ten_ms;
    raw[EX_MODIFIED_10MS] = ten_ms;
    raw[22] = utc;
    raw[EX_MODIFIED_UTC] = utc;
    raw[24] = utc;

    // 0xC0 Stream Extension entry
    let s_off = DIR_ENTRY;
    let flags = if first_cluster != 0 && no_fat_chain {
        EX_ALLOC_POSSIBLE | EX_NO_FAT_CHAIN
    } else {
        EX_ALLOC_POSSIBLE
    };
    raw[s_off + EX_TYPE] = EX_STREAM;
    raw[s_off + EX_FLAGS] = flags;
    raw[s_off + EX_NAME_LENGTH] = name_units.len() as u8;
    put_le16(&mut raw, s_off + EX_NAME_HASH, upcase.name_hash(name_units))?;
    put_le64(&mut raw, s_off + EX_VALID_LENGTH, data_length)?;
    put_le32(&mut raw, s_off + EX_FIRST_CLUSTER, first_cluster)?;
    put_le64(&mut raw, s_off + EX_DATA_LENGTH, data_length)?;

    // 0xC1 File Name entries
    for k in 0..name_entries {
        let n_off = (2 + k) * DIR_ENTRY;
        raw[n_off + EX_TYPE] = EX_NAME;
        raw[n_off + 1] = 0;
        for c in 0..EX_NAME_PER_ENTRY {
            let idx = k * EX_NAME_PER_ENTRY + c;
            if idx < name_units.len() {
                put_le16(&mut raw, n_off + EX_NAME_CHARS + 2 * c, name_units[idx])?;
            }
        }
    }

    let csum = set_checksum(&raw);
    put_le16(&mut raw, EX_SET_CHECKSUM, csum)?;
    Ok(raw)
}

fn find_free_slots(buf: &[u8], needed: usize) -> Option<usize> {
    let total = buf.len() / DIR_ENTRY;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for i in 0..total {
        let kind = buf[i * DIR_ENTRY];
        if kind == 0x00 {
            if run_len >= needed {
                return Some(run_start);
            }
            return if total - i >= needed {
                Some(i)
            } else if run_len > 0 && run_start + run_len == i && run_len + (total - i) >= needed {
                Some(run_start)
            } else {
                None
            };
        }
        if kind & EX_IN_USE == 0 {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len >= needed {
                return Some(run_start);
            }
        } else {
            run_len = 0;
        }
    }
    None
}

#[derive(Clone)]
struct DirCtx {
    is_root: bool,
    clusters: Vec<u32>,
    no_fat_chain: bool,
    /// When `!is_root`, location of this directory's own entry set inside its grandparent.
    grandparent_clusters: Vec<u32>,
    grandparent_entry_off: u64,
    grandparent_entry_raw: Vec<u8>,
}

fn names_eq_upcase(upcase: &Upcase, a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && upcase.name_hash(a) == upcase.name_hash(b) && {
        a.iter()
            .zip(b.iter())
            .all(|(&x, &y)| upcase.name_hash(&[x]) == upcase.name_hash(&[y]))
    }
}

fn resolve_dir(
    io: &mut SliceIo,
    boot: &Boot,
    fat: &[u32],
    root_clusters: &[u32],
    root_buf: &[u8],
    upcase: &Upcase,
    dir_parts: &[String],
) -> Result<(DirCtx, Vec<u8>)> {
    let mut ctx = DirCtx {
        is_root: true,
        clusters: root_clusters.to_vec(),
        no_fat_chain: false,
        grandparent_clusters: Vec::new(),
        grandparent_entry_off: 0,
        grandparent_entry_raw: Vec::new(),
    };
    let mut buf = root_buf.to_vec();
    for part in dir_parts {
        let want: Vec<u16> = part.encode_utf16().collect();
        let entries = parse_entries(&buf).entries;
        let found = entries
            .into_iter()
            .find(|e| names_eq_upcase(upcase, &e.name_units, &want))
            .ok_or_else(|| Error::Invalid(format!("parent directory '{part}' not found")))?;
        if found.attrs & EX_ATTR_DIR == 0 {
            return Err(Error::Invalid(format!("'{part}' is not a directory")));
        }
        let next_clusters = stream_clusters(
            boot,
            fat,
            found.first_cluster,
            found.data_length,
            found.no_fat_chain,
        )?;
        let next_len = next_clusters.len() * boot.cluster_bytes as usize;
        let next_buf = read_stream_slice(
            io,
            boot.heap_bytes(),
            boot.cluster_bytes,
            &next_clusters,
            0,
            next_len,
        )?;
        ctx = DirCtx {
            is_root: false,
            clusters: next_clusters,
            no_fat_chain: found.no_fat_chain,
            grandparent_clusters: ctx.clusters,
            grandparent_entry_off: (found.start_slot * DIR_ENTRY) as u64,
            grandparent_entry_raw: found.raw,
        };
        buf = next_buf;
    }
    Ok((ctx, buf))
}

fn expand_dir_if_needed(
    boot: &Boot,
    bm: &mut [u8],
    fat: &mut [u32],
    parent: &mut DirCtx,
    parent_buf: &mut Vec<u8>,
    needed_slots: usize,
    modified_fat: &mut Vec<u32>,
) -> Result<(Vec<u32>, bool)> {
    if find_free_slots(parent_buf, needed_slots).is_some() {
        return Ok((Vec::new(), false));
    }
    let cb = boot.cluster_bytes as usize;
    let extra_count = needed_slots.div_ceil(cb / DIR_ENTRY).max(1);
    let (extra, extra_contig) = alloc_clusters(boot, bm, fat, extra_count)?;
    let last_old = parent.clusters.last().copied();
    let stays_contig = !parent.is_root
        && parent.no_fat_chain
        && extra_contig
        && last_old.is_some_and(|l| extra[0] == l + 1);

    if parent.is_root {
        // Root directory always uses FAT chaining.
        if extra_contig {
            for i in 0..extra.len() {
                let next = if i + 1 < extra.len() {
                    extra[i + 1]
                } else {
                    EXFAT_EOC
                };
                fat[extra[i] as usize] = next;
                modified_fat.push(extra[i]);
            }
        } else {
            modified_fat.extend_from_slice(&extra);
        }
        if let Some(prev) = last_old {
            fat[prev as usize] = extra[0];
            modified_fat.push(prev);
        }
    } else if stays_contig {
        // Keep NoFatChain without touching FAT.
    } else {
        // Convert existing NoFatChain (if any) to explicit FAT chain and attach extra clusters.
        if parent.no_fat_chain {
            for i in 0..parent.clusters.len() {
                let next = if i + 1 < parent.clusters.len() {
                    parent.clusters[i + 1]
                } else {
                    extra[0]
                };
                fat[parent.clusters[i] as usize] = next;
                modified_fat.push(parent.clusters[i]);
            }
            parent.no_fat_chain = false;
        } else if let Some(prev) = last_old {
            fat[prev as usize] = extra[0];
            modified_fat.push(prev);
        }
        if extra_contig {
            for i in 0..extra.len() {
                let next = if i + 1 < extra.len() {
                    extra[i + 1]
                } else {
                    EXFAT_EOC
                };
                fat[extra[i] as usize] = next;
                modified_fat.push(extra[i]);
            }
        } else {
            modified_fat.extend_from_slice(&extra);
        }
    }

    parent.clusters.extend_from_slice(&extra);
    parent_buf.resize(parent_buf.len() + extra_count * cb, 0);

    let mut gp_dirty = false;
    if !parent.is_root {
        let new_len = (parent.clusters.len() as u64) * boot.cluster_bytes;
        let s_off = DIR_ENTRY;
        let new_flags = if parent.no_fat_chain {
            EX_ALLOC_POSSIBLE | EX_NO_FAT_CHAIN
        } else {
            EX_ALLOC_POSSIBLE
        };
        parent.grandparent_entry_raw[s_off + EX_FLAGS] = new_flags;
        put_le64(
            &mut parent.grandparent_entry_raw,
            s_off + EX_VALID_LENGTH,
            new_len,
        )?;
        put_le64(
            &mut parent.grandparent_entry_raw,
            s_off + EX_DATA_LENGTH,
            new_len,
        )?;
        let csum = set_checksum(&parent.grandparent_entry_raw);
        put_le16(&mut parent.grandparent_entry_raw, EX_SET_CHECKSUM, csum)?;
        gp_dirty = true;
    }
    Ok((extra, gp_dirty))
}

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
    let mut boot = read_boot(&mut io, len)?;
    let orig_fat = load_fat(&mut io, &boot)?;
    let mut fat = orig_fat.clone();
    let (root_clusters, root_buf, root_meta) = load_root_meta(&mut io, &boot, &fat)?;
    let orig_bm = read_stream_slice(
        &mut io,
        boot.heap_bytes(),
        boot.cluster_bytes,
        &root_meta.bitmap_clusters,
        0,
        root_meta.bitmap_len as usize,
    )?;
    let mut bm = orig_bm.clone();

    let (parent_parts, leaf) = parts.split_at(parts.len() - 1);
    let leaf = &leaf[0];
    let leaf_units = validate_exfat_name(leaf)?;
    let (mut parent, mut parent_buf) = resolve_dir(
        &mut io,
        &boot,
        &fat,
        &root_clusters,
        &root_buf,
        &root_meta.upcase,
        parent_parts,
    )?;
    let entries = parse_entries(&parent_buf).entries;
    let existing = entries
        .iter()
        .find(|e| names_eq_upcase(&root_meta.upcase, &e.name_units, &leaf_units))
        .cloned();

    let mut plan = FsWritePlan::blank(op, "exfat", format_fs_path(parts));
    plan.unit_kind = "cluster";
    let mut data_writes: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut modified_fat: Vec<u32> = Vec::new();
    let mut gp_dirty = false;
    let cb = boot.cluster_bytes as usize;

    match op {
        FsOp::Put => {
            let bytes = data.ok_or_else(|| Error::Usage("missing input file data".into()))?;
            plan.size_bytes = bytes.len() as u64;
            let mut old_clusters = Vec::new();
            let mut old_nfc = false;
            if let Some(ref ex) = existing {
                if !overwrite {
                    return Err(Error::Invalid(format!(
                        "target '{}' already exists (pass --overwrite to replace)",
                        plan.target_path
                    )));
                }
                if ex.attrs & EX_ATTR_DIR != 0 {
                    return Err(Error::Invalid(format!(
                        "target '{}' is a directory; cannot overwrite with a file",
                        plan.target_path
                    )));
                }
                old_clusters = stream_clusters(
                    &boot,
                    &fat,
                    ex.first_cluster,
                    ex.data_length,
                    ex.no_fat_chain,
                )?;
                old_nfc = ex.no_fat_chain;
                plan.overwritten = true;
                plan.freed_units = old_clusters.len() as u64;
            }

            let need_data = bytes.len().div_ceil(cb);
            let free_now = boot.clusters - count_used_clusters(&bm, boot.clusters);
            let mut freed_early = false;
            if !old_clusters.is_empty() && (free_now as usize) < need_data {
                free_clusters(&mut bm, &mut fat, &old_clusters, old_nfc);
                if !old_nfc {
                    modified_fat.extend_from_slice(&old_clusters);
                }
                freed_early = true;
            }

            let (file_clusters, no_fat_chain) =
                alloc_clusters(&boot, &mut bm, &mut fat, need_data)?;
            if !no_fat_chain {
                modified_fat.extend_from_slice(&file_clusters);
            }
            let first_cluster = file_clusters.first().copied().unwrap_or(0);
            for (i, &c) in file_clusters.iter().enumerate() {
                let start = i * cb;
                let end = (start + cb).min(bytes.len());
                let mut block = vec![0u8; cb];
                block[..end - start].copy_from_slice(&bytes[start..end]);
                data_writes.push((c, block));
            }

            if let Some(ref ex) = existing {
                for k in 0..ex.slot_count {
                    parent_buf[(ex.start_slot + k) * DIR_ENTRY] &= 0x7f;
                }
            }

            let set_raw = build_entry_set(
                &root_meta.upcase,
                &leaf_units,
                EX_ATTR_ARCHIVE,
                first_cluster,
                bytes.len() as u64,
                no_fat_chain,
            )?;
            let needed_slots = set_raw.len() / DIR_ENTRY;
            let (extra, expanded_gp) = expand_dir_if_needed(
                &boot,
                &mut bm,
                &mut fat,
                &mut parent,
                &mut parent_buf,
                needed_slots,
                &mut modified_fat,
            )?;
            gp_dirty |= expanded_gp;
            if !extra.is_empty() {
                plan.dir_expanded = true;
                for &c in &extra {
                    data_writes.push((c, vec![0u8; cb]));
                }
            }
            let start_slot = find_free_slots(&parent_buf, needed_slots)
                .ok_or_else(|| Error::Invalid("INSUFFICIENT_SPACE: directory is full".into()))?;
            let off = start_slot * DIR_ENTRY;
            parent_buf[off..off + set_raw.len()].copy_from_slice(&set_raw);

            if !old_clusters.is_empty() && !freed_early {
                free_clusters(&mut bm, &mut fat, &old_clusters, old_nfc);
                if !old_nfc {
                    modified_fat.extend_from_slice(&old_clusters);
                }
            }
            plan.allocated_units = (file_clusters.len() + extra.len()) as u64;
        }
        FsOp::Mkdir => {
            if existing.is_some() {
                return Err(Error::Invalid(format!(
                    "target '{}' already exists",
                    plan.target_path
                )));
            }
            let (dir_clusters, no_fat_chain) = alloc_clusters(&boot, &mut bm, &mut fat, 1)?;
            let new_dir_cluster = dir_clusters[0];
            if !no_fat_chain {
                modified_fat.push(new_dir_cluster);
            }
            data_writes.push((new_dir_cluster, vec![0u8; cb]));

            let set_raw = build_entry_set(
                &root_meta.upcase,
                &leaf_units,
                EX_ATTR_DIR,
                new_dir_cluster,
                boot.cluster_bytes,
                true,
            )?;
            let needed_slots = set_raw.len() / DIR_ENTRY;
            let (extra, expanded_gp) = expand_dir_if_needed(
                &boot,
                &mut bm,
                &mut fat,
                &mut parent,
                &mut parent_buf,
                needed_slots,
                &mut modified_fat,
            )?;
            gp_dirty |= expanded_gp;
            if !extra.is_empty() {
                plan.dir_expanded = true;
                for &c in &extra {
                    data_writes.push((c, vec![0u8; cb]));
                }
            }
            let start_slot = find_free_slots(&parent_buf, needed_slots)
                .ok_or_else(|| Error::Invalid("INSUFFICIENT_SPACE: directory is full".into()))?;
            let off = start_slot * DIR_ENTRY;
            parent_buf[off..off + set_raw.len()].copy_from_slice(&set_raw);
            plan.allocated_units = (1 + extra.len()) as u64;
        }
        FsOp::Rm => {
            let ex = existing.ok_or_else(|| {
                Error::Invalid(format!("target '{}' not found", plan.target_path))
            })?;
            let clusters = stream_clusters(
                &boot,
                &fat,
                ex.first_cluster,
                ex.data_length,
                ex.no_fat_chain,
            )?;
            if ex.attrs & EX_ATTR_DIR != 0 {
                let dlen = clusters.len() * cb;
                let dbuf = read_stream_slice(
                    &mut io,
                    boot.heap_bytes(),
                    boot.cluster_bytes,
                    &clusters,
                    0,
                    dlen,
                )?;
                let children = parse_entries(&dbuf).entries;
                if !children.is_empty() {
                    return Err(Error::Invalid(format!(
                        "directory '{}' is not empty",
                        plan.target_path
                    )));
                }
            }
            plan.size_bytes = ex.data_length;
            plan.freed_units = clusters.len() as u64;
            free_clusters(&mut bm, &mut fat, &clusters, ex.no_fat_chain);
            if !ex.no_fat_chain {
                modified_fat.extend_from_slice(&clusters);
            }
            for k in 0..ex.slot_count {
                parent_buf[(ex.start_slot + k) * DIR_ENTRY] &= 0x7f;
            }
        }
    }

    if !apply {
        return Ok(plan);
    }

    // Write data clusters -> directory buffers -> grandparent entry -> FAT -> Allocation Bitmap -> Boot regions.
    for (cluster, block) in &data_writes {
        io.write_at(boot.cluster_offset(*cluster)?, block)?;
    }
    write_stream_slice(
        &mut io,
        boot.heap_bytes(),
        boot.cluster_bytes,
        &parent.clusters,
        0,
        &parent_buf,
    )?;
    if gp_dirty {
        write_stream_slice(
            &mut io,
            boot.heap_bytes(),
            boot.cluster_bytes,
            &parent.grandparent_clusters,
            parent.grandparent_entry_off,
            &parent.grandparent_entry_raw,
        )?;
    }
    modified_fat.sort_unstable();
    modified_fat.dedup();
    for c in modified_fat {
        if fat[c as usize] != orig_fat[c as usize] {
            write_fat_entry(&mut io, &boot, c, fat[c as usize])?;
        }
    }
    if bm != orig_bm {
        write_stream_slice(
            &mut io,
            boot.heap_bytes(),
            boot.cluster_bytes,
            &root_meta.bitmap_clusters,
            0,
            &bm,
        )?;
    }

    let used = count_used_clusters(&bm, boot.clusters);
    let pct = ((u64::from(used) * 100) / u64::from(boot.clusters)).min(100) as u8;
    boot.main_region[EXFAT_PERCENT_IN_USE] = pct;
    fill_boot_checksum_sector(&mut boot.main_region, boot.bps as usize);
    io.write_at(0, &boot.main_region)?;

    let region_bytes = (EXFAT_BACKUP_REGION * boot.bps) as usize;
    let mut backup_region = io.read_vec(region_bytes as u64, region_bytes)?;
    if !boot_region_valid(&backup_region, boot.bps as usize) {
        backup_region = boot.main_region.clone();
    } else {
        backup_region[EXFAT_PERCENT_IN_USE] = pct;
        fill_boot_checksum_sector(&mut backup_region, boot.bps as usize);
    }
    io.write_at(region_bytes as u64, &backup_region)?;
    io.sync()?;
    Ok(plan)
}
