//! Pure-Rust mount-free writer for FAT16 and FAT32 volumes (`put`, `mkdir`, `rm`).
//!
//! Built from the public Microsoft FAT32 File System Specification (fatgen103).
//! Updates all active FAT copies, generates VFAT UTF-16 LFN + unique 8.3 short entries,
//! expands subdirectory / FAT32 root cluster chains when needed, and keeps primary and backup
//! FAT32 FSInfo sectors consistent.

use super::{FsOp, FsWritePlan, format_fs_path};
use crate::error::{Error, Result};
use crate::fs_fat::{dir::short_checksum, layout::*};
use crate::part_resize::{SliceIo, le16, le32, put_le32, read_stream_slice, write_stream_slice};
use chrono::{Datelike, Timelike, Utc};
use std::collections::HashSet;
use std::path::Path;

const FAT16_MIN_CLUSTERS: u64 = 4085;
const FAT16_MAX_CLUSTERS: u64 = 65_524;
const FAT32_MIN_CLUSTERS: u64 = 65_525;
const FAT32_MAX_CLUSTERS: u64 = 0x0fff_fff5;

const FAT16_CLN_SHUT_BIT: u32 = 0x4000;
const FAT32_CLN_SHUT_BIT: u32 = 0x0800_0000;
const FAT16_RESERVED1_OFF: usize = 0x25;
const FAT32_RESERVED1_OFF: usize = 0x41;

const FSINFO_FREE_COUNT: usize = 488;
const FSINFO_NEXT_FREE: usize = 492;
const FSINFO_TRAIL: usize = 508;
const FSINFO_TRAIL_SIG: u32 = 0xaa55_0000;

const ATTR_ARCHIVE: u8 = 0x20;
const DIR_NT_RES: usize = 12;
const DIR_CRT_TIME_TENTH: usize = 13;
const DIR_CRT_TIME: usize = 14;
const DIR_CRT_DATE: usize = 16;
const DIR_LST_ACC_DATE: usize = 18;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FatKind {
    Fat16,
    Fat32,
}

impl FatKind {
    fn name(self) -> &'static str {
        match self {
            Self::Fat16 => "fat16",
            Self::Fat32 => "fat32",
        }
    }
    fn entry_bytes(self) -> u64 {
        match self {
            Self::Fat16 => 2,
            Self::Fat32 => 4,
        }
    }
    fn mask(self, raw: u32) -> u32 {
        match self {
            Self::Fat16 => raw & 0xffff,
            Self::Fat32 => raw & FAT32_MASK,
        }
    }
    fn eoc_value(self) -> u32 {
        match self {
            Self::Fat16 => 0xffff,
            Self::Fat32 => 0x0fff_ffff,
        }
    }
    fn is_free(self, raw: u32) -> bool {
        self.mask(raw) == 0
    }
    fn is_eoc(self, raw: u32) -> bool {
        match self {
            Self::Fat16 => self.mask(raw) >= 0xfff8,
            Self::Fat32 => self.mask(raw) >= 0x0fff_fff8,
        }
    }
    fn is_bad(self, raw: u32) -> bool {
        match self {
            Self::Fat16 => self.mask(raw) == FAT16_BAD,
            Self::Fat32 => self.mask(raw) == FAT32_BAD,
        }
    }
    fn merge_raw(self, old_raw: u32, new_val: u32) -> u32 {
        match self {
            Self::Fat16 => new_val & 0xffff,
            Self::Fat32 => (old_raw & !FAT32_MASK) | (new_val & FAT32_MASK),
        }
    }
}

#[derive(Clone)]
struct Bpb {
    kind: FatKind,
    bps: u64,
    cluster_bytes: u64,
    num_fats: u8,
    mirrored: bool,
    active_fat: u8,
    fat_bytes: u64,
    fat_offset: u64,
    root_offset: u64,
    root_bytes: u64,
    root_cluster: u32,
    heap_offset: u64,
    clusters: u32,
    fs_info_sector: u16,
    backup_boot_sector: u16,
}

impl Bpb {
    fn cluster_offset(&self, cluster: u32) -> Result<u64> {
        if cluster < 2 || u64::from(cluster) >= u64::from(self.clusters) + 2 {
            return Err(Error::Invalid(format!(
                "FAT cluster {cluster} out of bounds (2..{})",
                u64::from(self.clusters) + 2
            )));
        }
        u64::from(cluster - 2)
            .checked_mul(self.cluster_bytes)
            .and_then(|o| o.checked_add(self.heap_offset))
            .ok_or_else(|| Error::Invalid("FAT cluster offset overflow".into()))
    }

    fn fat_copy_offset(&self, copy: u8) -> Result<u64> {
        u64::from(copy)
            .checked_mul(self.fat_bytes)
            .and_then(|o| o.checked_add(self.fat_offset))
            .ok_or_else(|| Error::Invalid("FAT copy offset overflow".into()))
    }

    fn active_fats(&self) -> Vec<u8> {
        if self.mirrored {
            (0..self.num_fats).collect()
        } else {
            vec![self.active_fat]
        }
    }
}

fn read_bpb(io: &mut SliceIo, slice_len: u64) -> Result<Bpb> {
    if slice_len < 512 {
        return Err(Error::Invalid("volume smaller than 512 bytes".into()));
    }
    let head = io.read_vec(0, 512)?;
    if head.get(SIGNATURE..SIGNATURE + 2) != Some(&[0x55, 0xaa]) {
        return Err(Error::Invalid("missing FAT boot sector signature".into()));
    }
    let jump = head.first().copied().unwrap_or(0);
    if !((jump == 0xeb && head.get(2).copied() == Some(0x90)) || jump == 0xe9) {
        return Err(Error::Invalid("invalid FAT jump instruction".into()));
    }
    let bps =
        u64::from(le16(&head, BYTES_PER_SECTOR).ok_or_else(|| Error::Invalid("bad BPB".into()))?);
    let spc = u64::from(head.get(SECTORS_PER_CLUSTER).copied().unwrap_or(0));
    let reserved =
        u64::from(le16(&head, RESERVED_SECTORS).ok_or_else(|| Error::Invalid("bad BPB".into()))?);
    let num_fats = head.get(NUMBER_OF_FATS).copied().unwrap_or(0);
    let root_entries =
        u64::from(le16(&head, ROOT_ENTRIES).ok_or_else(|| Error::Invalid("bad BPB".into()))?);
    let media = head.get(MEDIA).copied().unwrap_or(0);
    if !(bps.is_power_of_two() && (512..=4096).contains(&bps))
        || !(spc.is_power_of_two() && (1..=128).contains(&spc))
        || bps.saturating_mul(spc) > (1 << 16)
        || reserved == 0
        || !(1..=4).contains(&num_fats)
        || !(media == 0xf0 || media >= 0xf8)
    {
        return Err(Error::Invalid("invalid FAT BPB geometry".into()));
    }
    let total_sectors = match le16(&head, TOTAL_SECTORS_16).unwrap_or(0) {
        0 => u64::from(le32(&head, TOTAL_SECTORS_32).unwrap_or(0)),
        n => u64::from(n),
    };
    let fat_sectors = match le16(&head, FAT_SIZE_16).unwrap_or(0) {
        0 => u64::from(le32(&head, FAT_SIZE_32).unwrap_or(0)),
        n => u64::from(n),
    };
    if total_sectors == 0 || fat_sectors == 0 {
        return Err(Error::Invalid("zero FAT sector count".into()));
    }
    let vol_bytes = total_sectors
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("FAT volume size overflow".into()))?;
    if vol_bytes > slice_len {
        return Err(Error::Invalid(format!(
            "FAT volume claims {vol_bytes} bytes exceeding slice {slice_len}"
        )));
    }
    let root_sectors = (root_entries * 32).div_ceil(bps);
    let fats_total = fat_sectors
        .checked_mul(u64::from(num_fats))
        .ok_or_else(|| Error::Invalid("FAT table size overflow".into()))?;
    let first_data_sector = reserved
        .checked_add(fats_total)
        .and_then(|v| v.checked_add(root_sectors))
        .ok_or_else(|| Error::Invalid("FAT layout overflow".into()))?;
    if total_sectors <= first_data_sector {
        return Err(Error::Invalid("FAT has no data sectors".into()));
    }
    let clusters_u64 = (total_sectors - first_data_sector) / spc;
    let kind = if (FAT16_MIN_CLUSTERS..=FAT16_MAX_CLUSTERS).contains(&clusters_u64) {
        FatKind::Fat16
    } else if (FAT32_MIN_CLUSTERS..=FAT32_MAX_CLUSTERS).contains(&clusters_u64) {
        FatKind::Fat32
    } else if clusters_u64 < FAT16_MIN_CLUSTERS {
        return Err(Error::Invalid(
            "FS_WRITE_UNSUPPORTED: FAT12 writes are not supported (use FAT16, FAT32, exFAT, or Ext2/3/4)".into(),
        ));
    } else {
        return Err(Error::Invalid("invalid FAT cluster count".into()));
    };
    let dirty_off = match kind {
        FatKind::Fat16 => FAT16_RESERVED1_OFF,
        FatKind::Fat32 => FAT32_RESERVED1_OFF,
    };
    if head.get(dirty_off).copied().unwrap_or(0) & 0x01 != 0 {
        return Err(Error::Invalid(
            "DIRTY_FILESYSTEM: FAT dirty bit is set in boot sector; run fsck.vfat first".into(),
        ));
    }
    let (mirrored, active_fat, root_cluster, fs_info_sector, backup_boot_sector) = match kind {
        FatKind::Fat16 => (true, 0u8, 0u32, 0u16, 0u16),
        FatKind::Fat32 => {
            let ext = le16(&head, EXT_FLAGS).unwrap_or(0);
            let mirrored = ext & 0x0080 == 0;
            let active = if mirrored { 0 } else { (ext & 0x0f) as u8 };
            if active >= num_fats {
                return Err(Error::Invalid("invalid active FAT index".into()));
            }
            let rc = le32(&head, ROOT_CLUSTER).unwrap_or(0);
            if rc < 2 || u64::from(rc) >= clusters_u64 + 2 {
                return Err(Error::Invalid("invalid FAT32 root cluster".into()));
            }
            let fsi = le16(&head, FS_INFO).unwrap_or(0);
            let bkp = le16(&head, BACKUP_BOOT).unwrap_or(0);
            (mirrored, active, rc, fsi, bkp)
        }
    };
    let fat_bytes = fat_sectors * bps;
    let fat_offset = reserved * bps;
    let root_offset = fat_offset + fats_total * bps;
    let root_bytes = root_sectors * bps;
    let heap_offset = first_data_sector * bps;
    let fat_capacity = fat_bytes / kind.entry_bytes();
    if fat_capacity < clusters_u64 + 2 {
        return Err(Error::Invalid(
            "FAT table too small for cluster count".into(),
        ));
    }
    Ok(Bpb {
        kind,
        bps,
        cluster_bytes: bps * spc,
        num_fats,
        mirrored,
        active_fat,
        fat_bytes,
        fat_offset,
        root_offset,
        root_bytes,
        root_cluster,
        heap_offset,
        clusters: clusters_u64 as u32,
        fs_info_sector,
        backup_boot_sector,
    })
}

fn load_fat(io: &mut SliceIo, bpb: &Bpb) -> Result<Vec<u32>> {
    let entries = bpb.clusters as usize + 2;
    let active_off = bpb.fat_copy_offset(bpb.active_fat)?;
    let byte_len = entries
        .checked_mul(bpb.kind.entry_bytes() as usize)
        .ok_or_else(|| Error::Invalid("FAT length overflow".into()))?;
    let active = io.read_vec(active_off, byte_len)?;
    if bpb.mirrored {
        for copy in 0..bpb.num_fats {
            if copy == bpb.active_fat {
                continue;
            }
            let other_off = bpb.fat_copy_offset(copy)?;
            let other = io.read_vec(other_off, byte_len)?;
            if other != active {
                return Err(Error::Invalid(
                    "DIRTY_FILESYSTEM: mirrored FAT copies disagree; run fsck.vfat first".into(),
                ));
            }
        }
    }
    let mut out = Vec::with_capacity(entries);
    match bpb.kind {
        FatKind::Fat16 => {
            for c in active.as_chunks::<2>().0 {
                out.push(u32::from(u16::from_le_bytes(*c)));
            }
        }
        FatKind::Fat32 => {
            for c in active.as_chunks::<4>().0 {
                out.push(u32::from_le_bytes(*c));
            }
        }
    }
    let fat1 = out.get(1).copied().unwrap_or(0);
    let clean_bit = match bpb.kind {
        FatKind::Fat16 => FAT16_CLN_SHUT_BIT,
        FatKind::Fat32 => FAT32_CLN_SHUT_BIT,
    };
    if fat1 & clean_bit == 0 {
        return Err(Error::Invalid(
            "DIRTY_FILESYSTEM: FAT clean-shutdown bit is clear; run fsck.vfat first".into(),
        ));
    }
    Ok(out)
}

fn write_fat_entry(io: &mut SliceIo, bpb: &Bpb, cluster: u32, raw_val: u32) -> Result<()> {
    let eb = bpb.kind.entry_bytes();
    let rel = u64::from(cluster) * eb;
    for copy in bpb.active_fats() {
        let base = bpb.fat_copy_offset(copy)?;
        match bpb.kind {
            FatKind::Fat16 => io.write_at(base + rel, &(raw_val as u16).to_le_bytes())?,
            FatKind::Fat32 => io.write_at(base + rel, &raw_val.to_le_bytes())?,
        }
    }
    Ok(())
}

fn read_chain(bpb: &Bpb, fat: &[u32], first: u32) -> Result<Vec<u32>> {
    if first == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = first;
    let limit = bpb.clusters + 2;
    loop {
        if cur < 2 || cur >= limit {
            return Err(Error::Invalid(format!(
                "invalid cluster {cur} in FAT chain"
            )));
        }
        if !seen.insert(cur) {
            return Err(Error::Invalid("cycle detected in FAT chain".into()));
        }
        out.push(cur);
        let raw = fat.get(cur as usize).copied().unwrap_or(0);
        if bpb.kind.is_eoc(raw) {
            break;
        }
        if bpb.kind.is_free(raw) || bpb.kind.is_bad(raw) {
            return Err(Error::Invalid("broken FAT cluster chain".into()));
        }
        cur = bpb.kind.mask(raw);
    }
    Ok(out)
}

fn count_free(bpb: &Bpb, fat: &[u32]) -> (u32, u32) {
    let mut free = 0u32;
    let mut next_free = u32::MAX;
    let limit = bpb.clusters as usize + 2;
    for (i, &raw) in fat.iter().enumerate().take(limit).skip(2) {
        if bpb.kind.is_free(raw) {
            free = free.saturating_add(1);
            if next_free == u32::MAX {
                next_free = i as u32;
            }
        }
    }
    (free, next_free)
}

fn read_fsinfo_hint(io: &mut SliceIo, bpb: &Bpb) -> u32 {
    if bpb.kind != FatKind::Fat32 || bpb.fs_info_sector == 0 {
        return 2;
    }
    let off = u64::from(bpb.fs_info_sector) * bpb.bps;
    let Ok(sec) = io.read_vec(off, 512) else {
        return 2;
    };
    if le32(&sec, FSINFO_LEAD) != Some(FSINFO_LEAD_SIG)
        || le32(&sec, FSINFO_STRUCT) != Some(FSINFO_STRUCT_SIG)
        || le32(&sec, FSINFO_TRAIL) != Some(FSINFO_TRAIL_SIG)
    {
        return 2;
    }
    let hint = le32(&sec, FSINFO_NEXT_FREE).unwrap_or(2);
    if hint >= 2 && hint < bpb.clusters + 2 {
        hint
    } else {
        2
    }
}

fn update_fsinfo(io: &mut SliceIo, bpb: &Bpb, fat: &[u32]) -> Result<()> {
    if bpb.kind != FatKind::Fat32 || bpb.fs_info_sector == 0 {
        return Ok(());
    }
    let (free_count, next_free) = count_free(bpb, fat);
    let mut sectors = vec![u64::from(bpb.fs_info_sector)];
    if bpb.backup_boot_sector != 0 {
        sectors.push(u64::from(bpb.backup_boot_sector) + u64::from(bpb.fs_info_sector));
    }
    for sec_idx in sectors {
        let off = sec_idx * bpb.bps;
        if off + 512 > bpb.fat_offset {
            continue;
        }
        let mut sec = io.read_vec(off, 512)?;
        if le32(&sec, FSINFO_LEAD) == Some(FSINFO_LEAD_SIG)
            && le32(&sec, FSINFO_STRUCT) == Some(FSINFO_STRUCT_SIG)
            && le32(&sec, FSINFO_TRAIL) == Some(FSINFO_TRAIL_SIG)
        {
            put_le32(&mut sec, FSINFO_FREE_COUNT, free_count)?;
            put_le32(&mut sec, FSINFO_NEXT_FREE, next_free)?;
            io.write_at(off, &sec)?;
        }
    }
    Ok(())
}

#[derive(Clone)]
struct DirLoc {
    is_fixed_root: bool,
    is_root: bool,
    clusters: Vec<u32>,
}

impl DirLoc {
    fn read_bytes(&self, io: &mut SliceIo, bpb: &Bpb) -> Result<Vec<u8>> {
        if self.is_fixed_root {
            io.read_vec(bpb.root_offset, bpb.root_bytes as usize)
        } else {
            let len = self.clusters.len() * bpb.cluster_bytes as usize;
            read_stream_slice(
                io,
                bpb.heap_offset,
                bpb.cluster_bytes,
                &self.clusters,
                0,
                len,
            )
        }
    }

    fn write_bytes(&self, io: &mut SliceIo, bpb: &Bpb, data: &[u8]) -> Result<()> {
        if self.is_fixed_root {
            io.write_at(bpb.root_offset, data)
        } else {
            write_stream_slice(
                io,
                bpb.heap_offset,
                bpb.cluster_bytes,
                &self.clusters,
                0,
                data,
            )
        }
    }

    fn dotdot_cluster(&self) -> u32 {
        if self.is_root {
            0
        } else {
            self.clusters.first().copied().unwrap_or(0)
        }
    }
}

#[derive(Clone)]
struct ParsedDirEntry {
    name: String,
    short_raw: [u8; 11],
    attr: u8,
    first_cluster: u32,
    size: u32,
    slots: Vec<usize>, // LFN slot indices (oldest to newest) followed by short slot index
}

fn parse_dir_entries(buf: &[u8]) -> Vec<ParsedDirEntry> {
    let mut out = Vec::new();
    let mut lfns: Vec<(usize, u8, u8, [u16; 13])> = Vec::new();
    for (idx, e) in buf.as_chunks::<DIR_ENTRY>().0.iter().enumerate() {
        let first = e[0];
        if first == 0x00 {
            break;
        }
        if first == DIR_DELETED {
            lfns.clear();
            continue;
        }
        let attr = e[DIR_ATTR];
        if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
            if e[LFN_TYPE] == 0 && le16(e, LFN_CLUSTER) == Some(0) {
                let mut units = [0u16; 13];
                let spots = [
                    LFN_NAME1,
                    LFN_NAME1 + 2,
                    LFN_NAME1 + 4,
                    LFN_NAME1 + 6,
                    LFN_NAME1 + 8,
                    LFN_NAME2,
                    LFN_NAME2 + 2,
                    LFN_NAME2 + 4,
                    LFN_NAME2 + 6,
                    LFN_NAME2 + 8,
                    LFN_NAME2 + 10,
                    LFN_NAME3,
                    LFN_NAME3 + 2,
                ];
                for (slot, off) in units.iter_mut().zip(spots) {
                    *slot = le16(e, off).unwrap_or(0);
                }
                lfns.push((idx, first, e[LFN_CHECKSUM], units));
            } else {
                lfns.clear();
            }
            continue;
        }
        let parts = std::mem::take(&mut lfns);
        let Ok(mut short_raw) = <[u8; 11]>::try_from(&e[..11]) else {
            continue;
        };
        if attr & ATTR_VOLUME_ID != 0 {
            continue;
        }
        if short_raw == *b".          " || short_raw == *b"..         " {
            continue;
        }
        let orig_raw = short_raw;
        if short_raw[0] == DIR_KANJI_E5 {
            short_raw[0] = DIR_DELETED;
        }
        let chk = short_checksum(&short_raw);
        let mut slots = Vec::new();
        let lfn_name = if !parts.is_empty() && parts.iter().all(|p| p.2 == chk) {
            let n = parts.len();
            let orders_ok = parts.iter().enumerate().all(|(i, p)| {
                let want = (n - i) as u8 | if i == 0 { LFN_LAST } else { 0 };
                p.1 == want
            });
            if orders_ok {
                let mut units = Vec::new();
                let mut ended = false;
                let mut ok = true;
                for p in parts.iter().rev() {
                    for &u in &p.3 {
                        if ended {
                            if u != 0xffff && u != 0 {
                                ok = false;
                            }
                        } else if u == 0 {
                            ended = true;
                        } else {
                            units.push(u);
                        }
                    }
                }
                if ok && !units.is_empty() && units.len().div_ceil(13) == n {
                    slots.extend(parts.iter().map(|p| p.0));
                    Some(String::from_utf16_lossy(&units))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        slots.push(idx);
        let name = lfn_name.unwrap_or_else(|| short_raw_to_string(&orig_raw));
        let hi = u32::from(le16(e, DIR_CLUSTER_HI).unwrap_or(0));
        let lo = u32::from(le16(e, DIR_CLUSTER_LO).unwrap_or(0));
        out.push(ParsedDirEntry {
            name,
            short_raw: orig_raw,
            attr,
            first_cluster: (hi << 16) | lo,
            size: le32(e, DIR_SIZE).unwrap_or(0),
            slots,
        });
    }
    out
}

fn short_raw_to_string(raw: &[u8; 11]) -> String {
    fn trim(s: &[u8]) -> &[u8] {
        let end = s.iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1);
        &s[..end]
    }
    let base = trim(&raw[..8]);
    let ext = trim(&raw[8..]);
    let mut s = String::from_utf8_lossy(base).into_owned();
    if !ext.is_empty() {
        s.push('.');
        s.push_str(&String::from_utf8_lossy(ext));
    }
    s
}

fn names_eq(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn validate_fat_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::Usage("filename cannot be empty".into()));
    }
    if name.encode_utf16().count() > 255 {
        return Err(Error::Usage(
            "FAT long filename exceeds 255 UTF-16 units".into(),
        ));
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(Error::Usage(format!(
            "FAT filename '{name}' cannot end with a space or dot"
        )));
    }
    for ch in name.chars() {
        if matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control() {
            return Err(Error::Usage(format!(
                "FAT filename '{name}' contains forbidden character {ch:?}"
            )));
        }
    }
    Ok(())
}

fn is_legal_short_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b"$%'-_@~`!(){}^#&".contains(&b)
}

fn is_pure_short_name(name: &str) -> Option<[u8; 11]> {
    if name.is_empty() || name.starts_with('.') {
        return None;
    }
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) if !e.contains('.') => (b, e),
        Some(_) => return None,
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    if !base.bytes().all(is_legal_short_byte) || !ext.bytes().all(is_legal_short_byte) {
        return None;
    }
    let mut raw = [b' '; 11];
    raw[..base.len()].copy_from_slice(base.as_bytes());
    raw[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Some(raw)
}

fn generate_short_and_lfn(name: &str, existing: &HashSet<[u8; 11]>) -> ([u8; 11], bool) {
    if let Some(pure) = is_pure_short_name(name)
        && !existing.contains(&pure)
    {
        return (pure, false);
    }
    let trimmed = name.trim_start_matches('.');
    let (base_src, ext_src) = match trimmed.rfind('.') {
        Some(pos) if pos > 0 => (&trimmed[..pos], &trimmed[pos + 1..]),
        _ => (trimmed, ""),
    };
    let clean = |s: &str| -> Vec<u8> {
        let mut out = Vec::new();
        for ch in s.chars() {
            if ch == ' ' || ch == '.' {
                continue;
            }
            if ch.is_ascii() {
                let u = ch.to_ascii_uppercase() as u8;
                if is_legal_short_byte(u) {
                    out.push(u);
                } else {
                    out.push(b'_');
                }
            } else {
                out.push(b'_');
            }
        }
        out
    };
    let mut base = clean(base_src);
    if base.is_empty() {
        base.push(b'F');
    }
    let mut ext = clean(ext_src);
    ext.truncate(3);

    for n in 1u32..=999_999 {
        let suffix = format!("~{n}");
        let keep = 8usize.saturating_sub(suffix.len());
        let mut raw = [b' '; 11];
        let b_take = base.len().min(keep);
        raw[..b_take].copy_from_slice(&base[..b_take]);
        raw[b_take..b_take + suffix.len()].copy_from_slice(suffix.as_bytes());
        raw[8..8 + ext.len()].copy_from_slice(&ext);
        if !existing.contains(&raw) {
            return (raw, true);
        }
    }
    // Fallback with deterministic hex hash if 999,999 collisions occurred.
    let mut raw = [b' '; 11];
    let h = name.bytes().fold(0x811c_9dc5u32, |acc, b| {
        (acc ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    let hex = format!("{h:06X}~1");
    raw[..8].copy_from_slice(hex.as_bytes());
    raw[8..8 + ext.len()].copy_from_slice(&ext);
    (raw, true)
}

fn dos_now() -> (u16, u16, u8) {
    let now = Utc::now();
    let year = now.year().clamp(1980, 2107) as u16;
    let date = ((year - 1980) << 9) | ((now.month() as u16) << 5) | (now.day() as u16);
    let time =
        ((now.hour() as u16) << 11) | ((now.minute() as u16) << 5) | ((now.second() as u16) / 2);
    let tenth = ((now.second() % 2) * 100) as u8;
    (date, time, tenth)
}

struct DirEntrySpec<'a> {
    name: &'a str,
    short_raw: [u8; 11],
    needs_lfn: bool,
    attr: u8,
    first_cluster: u32,
    size: u32,
    date: u16,
    time: u16,
    tenth: u8,
}

fn build_dir_entry_set(spec: DirEntrySpec<'_>) -> Vec<[u8; DIR_ENTRY]> {
    let mut entries = Vec::new();
    if spec.needs_lfn {
        let units: Vec<u16> = spec.name.encode_utf16().collect();
        let chk = short_checksum(&spec.short_raw);
        let lfn_count = units.len().div_ceil(13);
        let spots = [
            LFN_NAME1,
            LFN_NAME1 + 2,
            LFN_NAME1 + 4,
            LFN_NAME1 + 6,
            LFN_NAME1 + 8,
            LFN_NAME2,
            LFN_NAME2 + 2,
            LFN_NAME2 + 4,
            LFN_NAME2 + 6,
            LFN_NAME2 + 8,
            LFN_NAME2 + 10,
            LFN_NAME3,
            LFN_NAME3 + 2,
        ];
        for i in (0..lfn_count).rev() {
            let mut e = [0u8; DIR_ENTRY];
            e[0] = (i as u8 + 1) | if i + 1 == lfn_count { LFN_LAST } else { 0 };
            e[DIR_ATTR] = ATTR_LONG_NAME;
            e[LFN_TYPE] = 0;
            e[LFN_CHECKSUM] = chk;
            e[LFN_CLUSTER..LFN_CLUSTER + 2].copy_from_slice(&0u16.to_le_bytes());
            for (k, &off) in spots.iter().enumerate() {
                let pos = i * 13 + k;
                let unit = if pos < units.len() {
                    units[pos]
                } else if pos == units.len() {
                    0x0000
                } else {
                    0xffff
                };
                e[off..off + 2].copy_from_slice(&unit.to_le_bytes());
            }
            entries.push(e);
        }
    }
    let mut s = [0u8; DIR_ENTRY];
    s[..11].copy_from_slice(&spec.short_raw);
    s[DIR_ATTR] = spec.attr;
    s[DIR_NT_RES] = 0;
    s[DIR_CRT_TIME_TENTH] = spec.tenth;
    s[DIR_CRT_TIME..DIR_CRT_TIME + 2].copy_from_slice(&spec.time.to_le_bytes());
    s[DIR_CRT_DATE..DIR_CRT_DATE + 2].copy_from_slice(&spec.date.to_le_bytes());
    s[DIR_LST_ACC_DATE..DIR_LST_ACC_DATE + 2].copy_from_slice(&spec.date.to_le_bytes());
    s[DIR_CLUSTER_HI..DIR_CLUSTER_HI + 2]
        .copy_from_slice(&((spec.first_cluster >> 16) as u16).to_le_bytes());
    s[DIR_WRITE_TIME..DIR_WRITE_TIME + 2].copy_from_slice(&spec.time.to_le_bytes());
    s[DIR_WRITE_DATE..DIR_WRITE_DATE + 2].copy_from_slice(&spec.date.to_le_bytes());
    s[DIR_CLUSTER_LO..DIR_CLUSTER_LO + 2]
        .copy_from_slice(&(spec.first_cluster as u16).to_le_bytes());
    s[DIR_SIZE..DIR_SIZE + 4].copy_from_slice(&spec.size.to_le_bytes());
    entries.push(s);
    entries
}

fn find_free_slots(buf: &[u8], needed: usize) -> Option<usize> {
    let total = buf.len() / DIR_ENTRY;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for i in 0..total {
        let first = buf[i * DIR_ENTRY];
        if first == 0x00 {
            if run_len >= needed {
                return Some(run_start);
            }
            // All slots from `i` through the end of `buf` are unused.
            return if total - i >= needed {
                Some(i)
            } else if run_len > 0 && run_start + run_len == i && run_len + (total - i) >= needed {
                Some(run_start)
            } else {
                None
            };
        }
        if first == DIR_DELETED {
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

fn allocate_clusters(bpb: &Bpb, fat: &mut [u32], count: usize, hint: u32) -> Result<Vec<u32>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let limit = bpb.clusters as usize + 2;
    let start = (hint as usize).clamp(2, limit.saturating_sub(1));
    let mut picked = Vec::with_capacity(count);
    for idx in (start..limit).chain(2..start) {
        if bpb.kind.is_free(fat[idx]) {
            picked.push(idx as u32);
            if picked.len() == count {
                break;
            }
        }
    }
    if picked.len() < count {
        return Err(Error::Invalid(format!(
            "INSUFFICIENT_SPACE: need {count} free FAT cluster(s), found only {}",
            picked.len()
        )));
    }
    for (i, &c) in picked.iter().enumerate() {
        let next = if i + 1 < picked.len() {
            picked[i + 1]
        } else {
            bpb.kind.eoc_value()
        };
        fat[c as usize] = bpb.kind.merge_raw(fat[c as usize], next);
    }
    Ok(picked)
}

fn free_chain_in_mem(bpb: &Bpb, fat: &mut [u32], chain: &[u32]) {
    for &c in chain {
        fat[c as usize] = bpb.kind.merge_raw(fat[c as usize], 0);
    }
}

fn resolve_dir(io: &mut SliceIo, bpb: &Bpb, fat: &[u32], dir_parts: &[String]) -> Result<DirLoc> {
    let mut cur = match bpb.kind {
        FatKind::Fat16 => DirLoc {
            is_fixed_root: true,
            is_root: true,
            clusters: Vec::new(),
        },
        FatKind::Fat32 => DirLoc {
            is_fixed_root: false,
            is_root: true,
            clusters: read_chain(bpb, fat, bpb.root_cluster)?,
        },
    };
    for part in dir_parts {
        let buf = cur.read_bytes(io, bpb)?;
        let entries = parse_dir_entries(&buf);
        let found = entries
            .into_iter()
            .find(|e| names_eq(&e.name, part))
            .ok_or_else(|| {
                Error::Invalid(format!("parent directory component '{part}' not found"))
            })?;
        if found.attr & ATTR_DIRECTORY == 0 {
            return Err(Error::Invalid(format!("'{part}' is not a directory")));
        }
        cur = DirLoc {
            is_fixed_root: false,
            is_root: false,
            clusters: read_chain(bpb, fat, found.first_cluster)?,
        };
    }
    Ok(cur)
}

fn dir_is_empty(io: &mut SliceIo, bpb: &Bpb, fat: &[u32], first_cluster: u32) -> Result<bool> {
    if first_cluster == 0 {
        return Ok(true);
    }
    let chain = read_chain(bpb, fat, first_cluster)?;
    let len = chain.len() * bpb.cluster_bytes as usize;
    let buf = read_stream_slice(io, bpb.heap_offset, bpb.cluster_bytes, &chain, 0, len)?;
    Ok(parse_dir_entries(&buf).is_empty())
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
    let bpb = read_bpb(&mut io, len)?;
    let orig_fat = load_fat(&mut io, &bpb)?;
    let mut fat = orig_fat.clone();
    let hint = read_fsinfo_hint(&mut io, &bpb);

    let (parent_parts, leaf) = parts.split_at(parts.len() - 1);
    let leaf = &leaf[0];
    validate_fat_name(leaf)?;
    let mut parent = resolve_dir(&mut io, &bpb, &fat, parent_parts)?;
    let mut parent_buf = parent.read_bytes(&mut io, &bpb)?;
    let entries = parse_dir_entries(&parent_buf);
    let existing = entries.iter().find(|e| names_eq(&e.name, leaf)).cloned();

    let mut plan = FsWritePlan::blank(op, bpb.kind.name(), format_fs_path(parts));
    plan.unit_kind = "cluster";

    let mut modified_clusters: Vec<u32> = Vec::new();
    let mut data_writes: Vec<(u32, Vec<u8>)> = Vec::new();
    let (date, time, tenth) = dos_now();

    match op {
        FsOp::Put => {
            let bytes = data.ok_or_else(|| Error::Usage("missing input file data".into()))?;
            let size_u32 = u32::try_from(bytes.len()).map_err(|_| {
                Error::Invalid("INSUFFICIENT_SPACE: file exceeds FAT 4 GiB maximum size".into())
            })?;
            plan.size_bytes = bytes.len() as u64;
            let mut old_chain = Vec::new();
            let mut existing_names: HashSet<[u8; 11]> =
                entries.iter().map(|e| e.short_raw).collect();

            if let Some(ref ex) = existing {
                if !overwrite {
                    return Err(Error::Invalid(format!(
                        "target '{}' already exists (pass --overwrite to replace)",
                        plan.target_path
                    )));
                }
                if ex.attr & ATTR_DIRECTORY != 0 {
                    return Err(Error::Invalid(format!(
                        "target '{}' is a directory; cannot overwrite with a file",
                        plan.target_path
                    )));
                }
                old_chain = read_chain(&bpb, &fat, ex.first_cluster)?;
                existing_names.remove(&ex.short_raw);
                plan.overwritten = true;
                plan.freed_units = old_chain.len() as u64;
            }

            let cb = bpb.cluster_bytes as usize;
            let need_data = bytes.len().div_ceil(cb);
            let (free_now, _) = count_free(&bpb, &fat);

            // Free old clusters first only when needed to fit the replacement on a tight volume.
            let mut freed_early = false;
            if !old_chain.is_empty() && (free_now as usize) < need_data {
                free_chain_in_mem(&bpb, &mut fat, &old_chain);
                modified_clusters.extend_from_slice(&old_chain);
                freed_early = true;
            }

            let file_chain = allocate_clusters(&bpb, &mut fat, need_data, hint)?;
            modified_clusters.extend_from_slice(&file_chain);
            let first_cluster = file_chain.first().copied().unwrap_or(0);
            for (i, &c) in file_chain.iter().enumerate() {
                let start = i * cb;
                let end = (start + cb).min(bytes.len());
                let mut block = vec![0u8; cb];
                block[..end - start].copy_from_slice(&bytes[start..end]);
                data_writes.push((c, block));
            }

            if let Some(ref ex) = existing {
                for &slot in &ex.slots {
                    parent_buf[slot * DIR_ENTRY] = DIR_DELETED;
                }
            }

            let (short_raw, needs_lfn) = generate_short_and_lfn(leaf, &existing_names);
            let set = build_dir_entry_set(DirEntrySpec {
                name: leaf,
                short_raw,
                needs_lfn,
                attr: ATTR_ARCHIVE,
                first_cluster,
                size: size_u32,
                date,
                time,
                tenth,
            });
            let extra = ensure_dir_slots(
                &bpb,
                &mut fat,
                &mut parent,
                &mut parent_buf,
                set.len(),
                hint,
            )?;
            if !extra.is_empty() {
                plan.dir_expanded = true;
                for &c in &extra {
                    data_writes.push((c, vec![0u8; cb]));
                }
                modified_clusters.extend_from_slice(&extra);
                if let Some(&last_old) =
                    parent.clusters.get(parent.clusters.len() - extra.len() - 1)
                {
                    modified_clusters.push(last_old);
                }
            }
            let start_slot = find_free_slots(&parent_buf, set.len())
                .ok_or_else(|| Error::Invalid("INSUFFICIENT_SPACE: directory is full".into()))?;
            for (i, entry) in set.iter().enumerate() {
                let off = (start_slot + i) * DIR_ENTRY;
                parent_buf[off..off + DIR_ENTRY].copy_from_slice(entry);
            }

            if !old_chain.is_empty() && !freed_early {
                free_chain_in_mem(&bpb, &mut fat, &old_chain);
                modified_clusters.extend_from_slice(&old_chain);
            }
            plan.allocated_units = (file_chain.len() + extra.len()) as u64;
        }
        FsOp::Mkdir => {
            if existing.is_some() {
                return Err(Error::Invalid(format!(
                    "target '{}' already exists",
                    plan.target_path
                )));
            }
            let cb = bpb.cluster_bytes as usize;
            let new_dir_chain = allocate_clusters(&bpb, &mut fat, 1, hint)?;
            let new_dir_cluster = new_dir_chain[0];
            modified_clusters.push(new_dir_cluster);

            let mut dir_block = vec![0u8; cb];
            let dot = build_dir_entry_set(DirEntrySpec {
                name: ".",
                short_raw: *b".          ",
                needs_lfn: false,
                attr: ATTR_DIRECTORY,
                first_cluster: new_dir_cluster,
                size: 0,
                date,
                time,
                tenth,
            });
            let dotdot = build_dir_entry_set(DirEntrySpec {
                name: "..",
                short_raw: *b"..         ",
                needs_lfn: false,
                attr: ATTR_DIRECTORY,
                first_cluster: parent.dotdot_cluster(),
                size: 0,
                date,
                time,
                tenth,
            });
            dir_block[..DIR_ENTRY].copy_from_slice(&dot[0]);
            dir_block[DIR_ENTRY..2 * DIR_ENTRY].copy_from_slice(&dotdot[0]);
            data_writes.push((new_dir_cluster, dir_block));

            let existing_names: HashSet<[u8; 11]> = entries.iter().map(|e| e.short_raw).collect();
            let (short_raw, needs_lfn) = generate_short_and_lfn(leaf, &existing_names);
            let set = build_dir_entry_set(DirEntrySpec {
                name: leaf,
                short_raw,
                needs_lfn,
                attr: ATTR_DIRECTORY,
                first_cluster: new_dir_cluster,
                size: 0,
                date,
                time,
                tenth,
            });
            let extra = ensure_dir_slots(
                &bpb,
                &mut fat,
                &mut parent,
                &mut parent_buf,
                set.len(),
                hint,
            )?;
            if !extra.is_empty() {
                plan.dir_expanded = true;
                for &c in &extra {
                    data_writes.push((c, vec![0u8; cb]));
                }
                modified_clusters.extend_from_slice(&extra);
                if let Some(&last_old) =
                    parent.clusters.get(parent.clusters.len() - extra.len() - 1)
                {
                    modified_clusters.push(last_old);
                }
            }
            let start_slot = find_free_slots(&parent_buf, set.len())
                .ok_or_else(|| Error::Invalid("INSUFFICIENT_SPACE: directory is full".into()))?;
            for (i, entry) in set.iter().enumerate() {
                let off = (start_slot + i) * DIR_ENTRY;
                parent_buf[off..off + DIR_ENTRY].copy_from_slice(entry);
            }
            plan.allocated_units = (1 + extra.len()) as u64;
        }
        FsOp::Rm => {
            let ex = existing.ok_or_else(|| {
                Error::Invalid(format!("target '{}' not found", plan.target_path))
            })?;
            if ex.attr & ATTR_DIRECTORY != 0
                && !dir_is_empty(&mut io, &bpb, &fat, ex.first_cluster)?
            {
                return Err(Error::Invalid(format!(
                    "directory '{}' is not empty",
                    plan.target_path
                )));
            }
            plan.size_bytes = u64::from(ex.size);
            let chain = read_chain(&bpb, &fat, ex.first_cluster)?;
            plan.freed_units = chain.len() as u64;
            free_chain_in_mem(&bpb, &mut fat, &chain);
            modified_clusters.extend_from_slice(&chain);
            for &slot in &ex.slots {
                parent_buf[slot * DIR_ENTRY] = DIR_DELETED;
            }
        }
    }

    if !apply {
        return Ok(plan);
    }

    // Write file/new-dir data clusters first, then directory entries, then FAT copies, then FSInfo.
    for (cluster, block) in &data_writes {
        let off = bpb.cluster_offset(*cluster)?;
        io.write_at(off, block)?;
    }
    parent.write_bytes(&mut io, &bpb, &parent_buf)?;
    modified_clusters.sort_unstable();
    modified_clusters.dedup();
    for c in modified_clusters {
        if fat[c as usize] != orig_fat[c as usize] {
            write_fat_entry(&mut io, &bpb, c, fat[c as usize])?;
        }
    }
    update_fsinfo(&mut io, &bpb, &fat)?;
    io.sync()?;
    Ok(plan)
}

fn ensure_dir_slots(
    bpb: &Bpb,
    fat: &mut [u32],
    parent: &mut DirLoc,
    parent_buf: &mut Vec<u8>,
    needed: usize,
    hint: u32,
) -> Result<Vec<u32>> {
    if find_free_slots(parent_buf, needed).is_some() {
        return Ok(Vec::new());
    }
    if parent.is_fixed_root {
        return Err(Error::Invalid(
            "INSUFFICIENT_SPACE: FAT16 root directory is full".into(),
        ));
    }
    let cb = bpb.cluster_bytes as usize;
    let slots_per_cluster = cb / DIR_ENTRY;
    let extra_count = needed.div_ceil(slots_per_cluster).max(1);
    let extra = allocate_clusters(bpb, fat, extra_count, hint)?;
    if let Some(&prev_last) = parent.clusters.last() {
        fat[prev_last as usize] = bpb.kind.merge_raw(fat[prev_last as usize], extra[0]);
    }
    parent.clusters.extend_from_slice(&extra);
    parent_buf.resize(parent_buf.len() + extra_count * cb, 0);
    Ok(extra)
}
