//! Pure-Rust FAT16 and FAT32 formatter following Microsoft `fatgen103` (v1.03).

use super::{FormatPlan, FsType, clear_signatures, serial_u32, too_small, zero_range};
use crate::error::{Error, Result};
use crate::fs_fat::layout::*;
use crate::part_resize::SliceIo;
use chrono::{Datelike, Timelike, Utc};

const FAT16_MIN_CLUSTERS: u64 = 4_085;
const FAT16_MAX_CLUSTERS: u64 = 65_524;
const FAT32_MIN_CLUSTERS: u64 = 65_525;
const FAT32_MAX_CLUSTERS: u64 = 0x0fff_fff5;

const FAT16_ROOT_ENTRIES: u16 = 512;
const FAT16_RESERVED_SECTORS: u16 = 1;
const FAT32_RESERVED_SECTORS: u16 = 32;
const FAT32_FSINFO_SECTOR: u16 = 1;
const FAT32_BACKUP_BOOT_SECTOR: u16 = 6;
const FAT32_BACKUP_FSINFO_SECTOR: u16 = 7;
const NUM_FATS: u8 = 2;
const MEDIA_FIXED: u8 = 0xf8;

const FSINFO_FREE_COUNT: usize = 488;
const FSINFO_NEXT_FREE: usize = 492;
const FSINFO_TRAIL: usize = 508;
const FSINFO_TRAIL_SIG: u32 = 0xaa55_0000;

const FAT16_LABEL_MAX: usize = 11;

struct FatLayout {
    fat32: bool,
    bps: u32,
    spc: u8,
    reserved: u16,
    root_entries: u16,
    root_sectors: u64,
    total_sectors: u64,
    fat_sectors: u64,
    clusters: u32,
    serial: u32,
    label_opt: Option<String>,
    bpb_label: [u8; 11],
}

fn sanitize_label(label: Option<&str>) -> Result<(Option<String>, [u8; FAT16_LABEL_MAX])> {
    let mut bpb = *b"NO NAME    ";
    let Some(raw) = label else {
        return Ok((None, bpb));
    };
    let upper: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if upper.is_empty() {
        return Ok((None, bpb));
    }
    if upper.len() > FAT16_LABEL_MAX || !upper.is_ascii() {
        return Err(Error::Usage(format!(
            "FAT volume label '{raw}' must be at most 11 ASCII characters"
        )));
    }
    for ch in upper.chars() {
        if matches!(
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
        ) {
            return Err(Error::Usage(format!(
                "FAT volume label '{raw}' contains forbidden character {ch:?}"
            )));
        }
    }
    bpb.fill(b' ');
    bpb[..upper.len()].copy_from_slice(upper.as_bytes());
    Ok((Some(upper), bpb))
}

fn compute_fat_sectors(
    total_sectors: u64,
    reserved: u64,
    root_sectors: u64,
    spc: u64,
    bps: u64,
    entry_bytes: u64,
) -> Option<(u64, u64)> {
    let usable = total_sectors.checked_sub(reserved.checked_add(root_sectors)?)?;
    if usable <= spc {
        return None;
    }
    let eps = bps / entry_bytes;
    let num = usable.checked_add(2 * spc)?;
    let den = eps.checked_mul(spc)?.checked_add(u64::from(NUM_FATS))?;
    let mut fat_sz = num.div_ceil(den).max(1);
    for _ in 0..8 {
        let overhead = u64::from(NUM_FATS).checked_mul(fat_sz)?;
        if overhead >= usable {
            return None;
        }
        let clusters = (usable - overhead) / spc;
        let need_bytes = clusters.checked_add(2)?.checked_mul(entry_bytes)?;
        let need_sectors = need_bytes.div_ceil(bps);
        if need_sectors <= fat_sz {
            return Some((fat_sz, clusters));
        }
        fat_sz = need_sectors;
    }
    None
}

fn choose_layout(
    fat32: bool,
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FatLayout> {
    let (label_opt, bpb_label) = sanitize_label(label)?;
    let total_sectors = part_len / u64::from(bps);
    if total_sectors > u64::from(u32::MAX) {
        return Err(Error::Output(format!(
            "FAT_VOLUME_TOO_LARGE: partition has {total_sectors} sectors, exceeding 32-bit FAT sector limit"
        )));
    }
    let reserved = if fat32 {
        FAT32_RESERVED_SECTORS
    } else {
        FAT16_RESERVED_SECTORS
    };
    let root_entries = if fat32 { 0 } else { FAT16_ROOT_ENTRIES };
    let root_sectors = (u64::from(root_entries) * 32).div_ceil(u64::from(bps));
    let entry_bytes = if fat32 { 4u64 } else { 2u64 };
    let (min_c, max_c) = if fat32 {
        (FAT32_MIN_CLUSTERS, FAT32_MAX_CLUSTERS)
    } else {
        (FAT16_MIN_CLUSTERS, FAT16_MAX_CLUSTERS)
    };

    // Preferred sectors-per-cluster following fatgen103 / standard Windows sizing tables.
    let mb = part_len >> 20;
    let preferred_cluster_bytes: u32 = if fat32 {
        if mb < 260 {
            bps
        } else if mb < 8 * 1024 {
            4096
        } else if mb < 16 * 1024 {
            8192
        } else if mb < 32 * 1024 {
            16384
        } else {
            32768
        }
    } else if mb < 16 {
        bps.max(1024)
    } else if mb < 128 {
        2048
    } else if mb < 256 {
        4096
    } else if mb < 512 {
        8192
    } else if mb < 1024 {
        16384
    } else {
        32768
    };
    let preferred_spc = (preferred_cluster_bytes / bps).clamp(1, 128) as u8;
    let mut candidates = vec![preferred_spc];
    for shift in 0..=7u32 {
        let spc = (1u32 << shift) as u8;
        if u32::from(spc) * bps <= 65536 && !candidates.contains(&spc) {
            candidates.push(spc);
        }
    }

    let mut chosen: Option<(u8, u64, u64)> = None;
    for spc in candidates {
        if let Some((fat_sz, clusters)) = compute_fat_sectors(
            total_sectors,
            u64::from(reserved),
            root_sectors,
            u64::from(spc),
            u64::from(bps),
            entry_bytes,
        ) && (min_c..=max_c).contains(&clusters)
        {
            chosen = Some((spc, fat_sz, clusters));
            break;
        }
    }

    let Some((spc, fat_sectors, clusters)) = chosen else {
        if !fat32 && total_sectors >= (FAT16_MAX_CLUSTERS + 64) * 128 {
            return Err(Error::Output(format!(
                "FAT_TYPE_BOUNDARY: partition ({part_len} B) exceeds maximum FAT16 cluster count ({FAT16_MAX_CLUSTERS}); format as fat32 or exfat"
            )));
        }
        let min_desc = if fat32 {
            "~33 MiB (65,525+ clusters at 512 B/sector)"
        } else {
            "~2.1 MiB (4,085+ clusters at 512 B/sector)"
        };
        return Err(too_small(format!(
            "{} requires at least {min_desc}, got {part_len} B ({total_sectors} sectors)",
            if fat32 { "FAT32" } else { "FAT16" }
        )));
    };

    Ok(FatLayout {
        fat32,
        bps,
        spc,
        reserved,
        root_entries,
        root_sectors,
        total_sectors,
        fat_sectors,
        clusters: clusters as u32,
        serial: serial_u32(&entropy),
        label_opt,
        bpb_label,
    })
}

fn to_plan(l: &FatLayout, part_len: u64) -> FormatPlan {
    let fs = if l.fat32 {
        FsType::Fat32
    } else {
        FsType::Fat16
    };
    let cluster_bytes = l.bps * u32::from(l.spc);
    FormatPlan {
        filesystem: fs.as_str().into(),
        sector_size: l.bps,
        partition_bytes: part_len,
        unit_size: cluster_bytes,
        unit_kind: "cluster",
        total_units: u64::from(l.clusters),
        volume_label: l.label_opt.clone(),
        volume_id: format!("{:04X}-{:04X}", l.serial >> 16, l.serial & 0xffff),
        gpt_type_guid: fs.gpt_type_guid(),
        mbr_type_byte: format!("0x{:02X}", fs.mbr_type_byte()),
        warnings: Vec::new(),
    }
}

pub(super) fn plan(
    fat32: bool,
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let layout = choose_layout(fat32, bps, part_len, label, entropy)?;
    Ok(to_plan(&layout, part_len))
}

fn dos_now() -> (u16, u16) {
    let now = Utc::now();
    let year = now.year().clamp(1980, 2107) as u16;
    let date = ((year - 1980) << 9) | ((now.month() as u16) << 5) | (now.day() as u16);
    let time =
        ((now.hour() as u16) << 11) | ((now.minute() as u16) << 5) | ((now.second() / 2) as u16);
    (date, time)
}

fn build_boot_sector(l: &FatLayout) -> Vec<u8> {
    let mut b = vec![0u8; l.bps as usize];
    if l.fat32 {
        b[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    } else {
        b[0..3].copy_from_slice(&[0xeb, 0x3c, 0x90]);
    }
    b[3..11].copy_from_slice(b"NECROFS ");
    b[BYTES_PER_SECTOR..BYTES_PER_SECTOR + 2].copy_from_slice(&(l.bps as u16).to_le_bytes());
    b[SECTORS_PER_CLUSTER] = l.spc;
    b[RESERVED_SECTORS..RESERVED_SECTORS + 2].copy_from_slice(&l.reserved.to_le_bytes());
    b[NUMBER_OF_FATS] = NUM_FATS;
    b[ROOT_ENTRIES..ROOT_ENTRIES + 2].copy_from_slice(&l.root_entries.to_le_bytes());
    if !l.fat32 && l.total_sectors <= u64::from(u16::MAX) {
        b[TOTAL_SECTORS_16..TOTAL_SECTORS_16 + 2]
            .copy_from_slice(&(l.total_sectors as u16).to_le_bytes());
    } else {
        b[TOTAL_SECTORS_32..TOTAL_SECTORS_32 + 4]
            .copy_from_slice(&(l.total_sectors as u32).to_le_bytes());
    }
    b[MEDIA] = MEDIA_FIXED;
    if !l.fat32 {
        b[FAT_SIZE_16..FAT_SIZE_16 + 2].copy_from_slice(&(l.fat_sectors as u16).to_le_bytes());
    }
    // Standard synthetic CHS geometry expected by disk checkers.
    b[24..26].copy_from_slice(&63u16.to_le_bytes());
    b[26..28].copy_from_slice(&255u16.to_le_bytes());

    if l.fat32 {
        b[FAT_SIZE_32..FAT_SIZE_32 + 4].copy_from_slice(&(l.fat_sectors as u32).to_le_bytes());
        b[EXT_FLAGS..EXT_FLAGS + 2].copy_from_slice(&0u16.to_le_bytes()); // mirrored FATs
        b[42..44].copy_from_slice(&0u16.to_le_bytes()); // FS version 0.0
        b[ROOT_CLUSTER..ROOT_CLUSTER + 4].copy_from_slice(&2u32.to_le_bytes());
        b[FS_INFO..FS_INFO + 2].copy_from_slice(&FAT32_FSINFO_SECTOR.to_le_bytes());
        b[BACKUP_BOOT..BACKUP_BOOT + 2].copy_from_slice(&FAT32_BACKUP_BOOT_SECTOR.to_le_bytes());
        b[64] = 0x80; // BS_DrvNum
        b[65] = 0x00; // BS_Reserved1 (clean)
        b[BOOT_SIGNATURE_32] = 0x29;
        b[VOLUME_ID_32..VOLUME_ID_32 + 4].copy_from_slice(&l.serial.to_le_bytes());
        b[VOLUME_LABEL_32..VOLUME_LABEL_32 + 11].copy_from_slice(&l.bpb_label);
        b[82..90].copy_from_slice(b"FAT32   ");
    } else {
        b[36] = 0x80; // BS_DrvNum
        b[37] = 0x00; // BS_Reserved1 (clean)
        b[BOOT_SIGNATURE_16] = 0x29;
        b[VOLUME_ID_16..VOLUME_ID_16 + 4].copy_from_slice(&l.serial.to_le_bytes());
        b[VOLUME_LABEL_16..VOLUME_LABEL_16 + 11].copy_from_slice(&l.bpb_label);
        b[54..62].copy_from_slice(b"FAT16   ");
    }
    b[SIGNATURE..SIGNATURE + 2].copy_from_slice(&[0x55, 0xaa]);
    b
}

fn build_fsinfo(l: &FatLayout) -> Vec<u8> {
    let mut s = vec![0u8; l.bps as usize];
    s[FSINFO_LEAD..FSINFO_LEAD + 4].copy_from_slice(&FSINFO_LEAD_SIG.to_le_bytes());
    s[FSINFO_STRUCT..FSINFO_STRUCT + 4].copy_from_slice(&FSINFO_STRUCT_SIG.to_le_bytes());
    // Cluster 2 holds the root directory; all remaining clusters are free.
    let free = l.clusters.saturating_sub(1);
    s[FSINFO_FREE_COUNT..FSINFO_FREE_COUNT + 4].copy_from_slice(&free.to_le_bytes());
    s[FSINFO_NEXT_FREE..FSINFO_NEXT_FREE + 4].copy_from_slice(&3u32.to_le_bytes());
    s[FSINFO_TRAIL..FSINFO_TRAIL + 4].copy_from_slice(&FSINFO_TRAIL_SIG.to_le_bytes());
    s
}

fn build_label_entry(bpb_label: &[u8; 11]) -> [u8; DIR_ENTRY] {
    let mut e = [0u8; DIR_ENTRY];
    e[DIR_NAME..DIR_NAME + 11].copy_from_slice(bpb_label);
    e[DIR_ATTR] = ATTR_VOLUME_ID;
    let (date, time) = dos_now();
    e[DIR_WRITE_TIME..DIR_WRITE_TIME + 2].copy_from_slice(&time.to_le_bytes());
    e[DIR_WRITE_DATE..DIR_WRITE_DATE + 2].copy_from_slice(&date.to_le_bytes());
    e
}

pub(super) fn format(
    io: &mut SliceIo,
    fat32: bool,
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let l = choose_layout(fat32, bps, part_len, label, entropy)?;
    let bps_u64 = u64::from(l.bps);
    let fat_bytes = l.fat_sectors * bps_u64;
    let fat1_off = u64::from(l.reserved) * bps_u64;
    let fat2_off = fat1_off + fat_bytes;
    let root_off = fat2_off + fat_bytes;
    let root_bytes = if l.fat32 {
        bps_u64 * u64::from(l.spc)
    } else {
        l.root_sectors * bps_u64
    };

    // Clear stale signatures and zero the entire metadata area plus root directory.
    clear_signatures(io, part_len)?;
    zero_range(io, 0, root_off + root_bytes)?;

    let boot = build_boot_sector(&l);
    io.write_at(0, &boot)?;
    if l.fat32 {
        let fsinfo = build_fsinfo(&l);
        io.write_at(u64::from(FAT32_FSINFO_SECTOR) * bps_u64, &fsinfo)?;
        io.write_at(u64::from(FAT32_BACKUP_BOOT_SECTOR) * bps_u64, &boot)?;
        io.write_at(u64::from(FAT32_BACKUP_FSINFO_SECTOR) * bps_u64, &fsinfo)?;
    }

    // Write reserved FAT header entries (media byte + clean EOC) and FAT32 root EOC to both FATs.
    let fat_head: Vec<u8> = if l.fat32 {
        let mut h = Vec::with_capacity(12);
        h.extend_from_slice(&(0x0fff_ff00u32 | u32::from(MEDIA_FIXED)).to_le_bytes());
        h.extend_from_slice(&0x0fff_ffffu32.to_le_bytes());
        h.extend_from_slice(&0x0fff_ffffu32.to_le_bytes()); // root directory cluster 2 EOC
        h
    } else {
        let mut h = Vec::with_capacity(4);
        h.extend_from_slice(&(0xff00u16 | u16::from(MEDIA_FIXED)).to_le_bytes());
        h.extend_from_slice(&0xffffu16.to_le_bytes());
        h
    };
    io.write_at(fat1_off, &fat_head)?;
    io.write_at(fat2_off, &fat_head)?;

    if l.label_opt.is_some() {
        let entry = build_label_entry(&l.bpb_label);
        io.write_at(root_off, &entry)?;
    }

    Ok(to_plan(&l, part_len))
}
