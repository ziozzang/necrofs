//! Pure-Rust exFAT formatter following the public Microsoft exFAT file system specification.

use super::{FormatPlan, FsType, clear_signatures, serial_u32, too_small, zero_range};
use crate::error::{Error, Result};
use crate::fs_fat::{boot::exfat_checksum, exfat::table_checksum, layout::*};
use crate::part_resize::SliceIo;

const EXFAT_REVISION: u16 = 0x0100;
const EXFAT_BOOT_REGION_SECTORS: u64 = 12;
const EXFAT_FAT_OFFSET_SECTORS: u64 = 24;
const EXFAT_EOC: u32 = 0xffff_ffff;
const EXFAT_MEDIA_ENTRY: u32 = 0xffff_fff8;
const EXFAT_LABEL_MAX_CHARS: usize = 11;

struct ExfatLayout {
    bps: u32,
    sector_shift: u8,
    cluster_shift: u8,
    cluster_bytes: u32,
    volume_sectors: u64,
    fat_offset: u32,
    fat_length: u32,
    heap_offset: u32,
    cluster_count: u32,
    bitmap_first: u32,
    bitmap_len: u64,
    bitmap_clusters: u32,
    upcase_first: u32,
    upcase_bytes: Vec<u8>,
    upcase_clusters: u32,
    root_cluster: u32,
    used_clusters: u32,
    serial: u32,
    label: Option<String>,
}

/// Build a compressed exFAT BMP up-case table strictly from Unicode simple uppercase rules.
fn build_upcase_table() -> Vec<u8> {
    let mut mapped = vec![0u16; 0x1_0000];
    let mut last_diff = 0usize;
    for (cp, slot) in mapped.iter_mut().enumerate() {
        let up = char::from_u32(cp as u32)
            .and_then(|ch| {
                let mut it = ch.to_uppercase();
                match (it.next(), it.next()) {
                    (Some(u), None) if (u as u32) <= 0xffff => Some(u as u16),
                    _ => None,
                }
            })
            .unwrap_or(cp as u16);
        *slot = up;
        if usize::from(up) != cp {
            last_diff = cp;
        }
    }
    let limit = (last_diff + 1).min(mapped.len());
    let mut out = Vec::with_capacity(4096);
    let mut i = 0usize;
    while i < limit {
        if usize::from(mapped[i]) == i {
            let start = i;
            while i < limit && usize::from(mapped[i]) == i && (i - start) < 0xffff {
                i += 1;
            }
            let run = i - start;
            if run >= 2 {
                out.extend_from_slice(&0xffffu16.to_le_bytes());
                out.extend_from_slice(&(run as u16).to_le_bytes());
            } else {
                out.extend_from_slice(&(start as u16).to_le_bytes());
            }
        } else {
            out.extend_from_slice(&mapped[i].to_le_bytes());
            i += 1;
        }
    }
    out
}

fn validate_label(label: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.encode_utf16().count() > EXFAT_LABEL_MAX_CHARS {
        return Err(Error::Usage(format!(
            "exFAT volume label '{raw}' exceeds {EXFAT_LABEL_MAX_CHARS} UTF-16 code units"
        )));
    }
    for ch in trimmed.chars() {
        if ch.is_control() || matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            return Err(Error::Usage(format!(
                "exFAT volume label '{raw}' contains forbidden character {ch:?}"
            )));
        }
    }
    Ok(Some(trimmed.to_owned()))
}

fn choose_layout(
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<ExfatLayout> {
    let clean_label = validate_label(label)?;
    let sector_shift = bps.trailing_zeros() as u8;
    let bps_u64 = u64::from(bps);
    let volume_sectors = part_len / bps_u64;
    let min_bytes = 1u64 << 20;
    if part_len < min_bytes || volume_sectors <= EXFAT_FAT_OFFSET_SECTORS + 8 {
        return Err(too_small(format!(
            "exFAT requires at least 1 MiB, got {part_len} B ({volume_sectors} sectors)"
        )));
    }

    // Standard exFAT cluster sizing.
    let mb = part_len >> 20;
    let target_cluster_bytes: u32 = if mb <= 256 {
        4096
    } else if mb <= 32 * 1024 {
        32768
    } else {
        131072
    };
    let max_shift = 25u8.saturating_sub(sector_shift);
    let cluster_shift = (target_cluster_bytes.max(bps) / bps)
        .trailing_zeros()
        .min(u32::from(max_shift)) as u8;
    let spc = 1u64 << cluster_shift;
    let cluster_bytes = bps * (spc as u32);
    let cb_u64 = u64::from(cluster_bytes);

    let fat_offset = EXFAT_FAT_OFFSET_SECTORS;
    // Fixed-point solve for FAT length and cluster count.
    let avail_sectors = volume_sectors.saturating_sub(fat_offset);
    let mut fat_length = 1u64;
    let mut heap_offset = fat_offset + fat_length;
    let mut cluster_count = 0u64;
    for _ in 0..8 {
        heap_offset = (fat_offset + fat_length).next_multiple_of(spc);
        if heap_offset >= volume_sectors {
            return Err(too_small(format!(
                "exFAT partition ({part_len} B) cannot fit boot regions and FAT"
            )));
        }
        cluster_count = (volume_sectors - heap_offset) / spc;
        let need_fat = ((cluster_count.saturating_add(2)) * 4).div_ceil(bps_u64);
        if need_fat <= fat_length {
            break;
        }
        fat_length = need_fat;
    }
    if fat_length >= avail_sectors || cluster_count == 0 || cluster_count > u64::from(u32::MAX - 10)
    {
        return Err(too_small(format!(
            "exFAT partition ({part_len} B) has invalid cluster count {cluster_count}"
        )));
    }
    let fat_length_u32 = u32::try_from(fat_length)
        .map_err(|_| Error::Output("exFAT FAT length exceeds 32-bit field".into()))?;
    let heap_offset_u32 = u32::try_from(heap_offset)
        .map_err(|_| Error::Output("exFAT cluster heap offset exceeds 32-bit field".into()))?;
    let cluster_count_u32 = cluster_count as u32;

    let bitmap_len = cluster_count.div_ceil(8);
    let bitmap_clusters = bitmap_len.div_ceil(cb_u64).max(1) as u32;
    let upcase_bytes = build_upcase_table();
    let upcase_clusters = (upcase_bytes.len() as u64).div_ceil(cb_u64).max(1) as u32;
    let root_clusters = 1u32;
    let used_clusters = bitmap_clusters
        .saturating_add(upcase_clusters)
        .saturating_add(root_clusters);
    if used_clusters >= cluster_count_u32 {
        return Err(too_small(format!(
            "exFAT partition ({part_len} B) cannot hold bitmap ({bitmap_clusters}), up-case ({upcase_clusters}), and root directory clusters"
        )));
    }

    let bitmap_first = 2;
    let upcase_first = bitmap_first + bitmap_clusters;
    let root_cluster = upcase_first + upcase_clusters;

    Ok(ExfatLayout {
        bps,
        sector_shift,
        cluster_shift,
        cluster_bytes,
        volume_sectors,
        fat_offset: fat_offset as u32,
        fat_length: fat_length_u32,
        heap_offset: heap_offset_u32,
        cluster_count: cluster_count_u32,
        bitmap_first,
        bitmap_len,
        bitmap_clusters,
        upcase_first,
        upcase_bytes,
        upcase_clusters,
        root_cluster,
        used_clusters,
        serial: serial_u32(&entropy),
        label: clean_label,
    })
}

fn to_plan(l: &ExfatLayout, part_len: u64) -> FormatPlan {
    FormatPlan {
        filesystem: FsType::Exfat.as_str().into(),
        sector_size: l.bps,
        partition_bytes: part_len,
        unit_size: l.cluster_bytes,
        unit_kind: "cluster",
        total_units: u64::from(l.cluster_count),
        volume_label: l.label.clone(),
        volume_id: format!("{:04X}-{:04X}", l.serial >> 16, l.serial & 0xffff),
        gpt_type_guid: FsType::Exfat.gpt_type_guid(),
        mbr_type_byte: format!("0x{:02X}", FsType::Exfat.mbr_type_byte()),
        warnings: Vec::new(),
    }
}

pub(super) fn plan(
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let layout = choose_layout(bps, part_len, label, entropy)?;
    Ok(to_plan(&layout, part_len))
}

fn build_boot_region(l: &ExfatLayout) -> Vec<u8> {
    let sec = l.bps as usize;
    let mut region = vec![0u8; sec * (EXFAT_BOOT_REGION_SECTORS as usize)];

    // Sector 0: Main Boot Sector.
    let s0 = &mut region[0..sec];
    s0[0..3].copy_from_slice(&[0xeb, 0x76, 0x90]);
    s0[EXFAT_NAME..EXFAT_NAME + 8].copy_from_slice(b"EXFAT   ");
    // PartitionOffset (64..72) left 0 so standalone extracted slices check cleanly.
    s0[EXFAT_VOLUME_LENGTH..EXFAT_VOLUME_LENGTH + 8]
        .copy_from_slice(&l.volume_sectors.to_le_bytes());
    s0[EXFAT_FAT_OFFSET..EXFAT_FAT_OFFSET + 4].copy_from_slice(&l.fat_offset.to_le_bytes());
    s0[EXFAT_FAT_LENGTH..EXFAT_FAT_LENGTH + 4].copy_from_slice(&l.fat_length.to_le_bytes());
    s0[EXFAT_HEAP_OFFSET..EXFAT_HEAP_OFFSET + 4].copy_from_slice(&l.heap_offset.to_le_bytes());
    s0[EXFAT_CLUSTER_COUNT..EXFAT_CLUSTER_COUNT + 4]
        .copy_from_slice(&l.cluster_count.to_le_bytes());
    s0[EXFAT_ROOT_CLUSTER..EXFAT_ROOT_CLUSTER + 4].copy_from_slice(&l.root_cluster.to_le_bytes());
    s0[EXFAT_SERIAL..EXFAT_SERIAL + 4].copy_from_slice(&l.serial.to_le_bytes());
    s0[104..106].copy_from_slice(&EXFAT_REVISION.to_le_bytes());
    s0[EXFAT_VOLUME_FLAGS..EXFAT_VOLUME_FLAGS + 2].copy_from_slice(&0u16.to_le_bytes());
    s0[EXFAT_SECTOR_SHIFT] = l.sector_shift;
    s0[EXFAT_CLUSTER_SHIFT] = l.cluster_shift;
    s0[EXFAT_NUMBER_OF_FATS] = 1;
    s0[111] = 0x80; // DriveSelect
    let pct = ((u64::from(l.used_clusters) * 100) / u64::from(l.cluster_count)).min(100) as u8;
    s0[EXFAT_PERCENT_IN_USE] = pct;
    s0[SIGNATURE..SIGNATURE + 2].copy_from_slice(&[0x55, 0xaa]);

    // Sectors 1..=8: Extended Boot Sectors ending with 0x00 0x00 0x55 0xAA.
    for idx in 1..=8usize {
        let end = (idx + 1) * sec;
        region[end - 4..end].copy_from_slice(&[0x00, 0x00, 0x55, 0xaa]);
    }
    // Sector 9: OEM Parameters (zeroed). Sector 10: Reserved (zeroed).
    // Sector 11: Boot Checksum repeated across the entire sector.
    let csum = exfat_checksum(&region, sec);
    let s11 = &mut region[11 * sec..12 * sec];
    for chunk in s11.as_chunks_mut::<4>().0 {
        *chunk = csum.to_le_bytes();
    }
    region
}

pub(super) fn format(
    io: &mut SliceIo,
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let l = choose_layout(bps, part_len, label, entropy)?;
    let bps_u64 = u64::from(l.bps);
    let cb_u64 = u64::from(l.cluster_bytes);
    let fat_off = u64::from(l.fat_offset) * bps_u64;
    let fat_bytes = u64::from(l.fat_length) * bps_u64;
    let heap_off = u64::from(l.heap_offset) * bps_u64;
    let meta_end = heap_off + u64::from(l.used_clusters) * cb_u64;

    clear_signatures(io, part_len)?;
    zero_range(io, 0, meta_end)?;

    // Main (sectors 0..11) and Backup (sectors 12..23) boot regions.
    let boot = build_boot_region(&l);
    io.write_at(0, &boot)?;
    io.write_at(EXFAT_BACKUP_REGION * bps_u64, &boot)?;

    // Initialize FAT: media descriptor, reserved EOC, bitmap chain, up-case chain, root EOC.
    let mut fat_entries = vec![0u32; (l.root_cluster + 1) as usize];
    fat_entries[0] = EXFAT_MEDIA_ENTRY;
    fat_entries[1] = EXFAT_EOC;
    for i in 0..l.bitmap_clusters {
        let c = l.bitmap_first + i;
        fat_entries[c as usize] = if i + 1 < l.bitmap_clusters {
            c + 1
        } else {
            EXFAT_EOC
        };
    }
    for i in 0..l.upcase_clusters {
        let c = l.upcase_first + i;
        fat_entries[c as usize] = if i + 1 < l.upcase_clusters {
            c + 1
        } else {
            EXFAT_EOC
        };
    }
    fat_entries[l.root_cluster as usize] = EXFAT_EOC;
    let mut fat_head = Vec::with_capacity(fat_entries.len() * 4);
    for v in fat_entries {
        fat_head.extend_from_slice(&v.to_le_bytes());
    }
    debug_assert!((fat_head.len() as u64) <= fat_bytes);
    io.write_at(fat_off, &fat_head)?;

    // Allocation Bitmap: mark clusters 2..2 + used_clusters as allocated.
    let mut bm = vec![0u8; l.bitmap_len as usize];
    for bit in 0..l.used_clusters as usize {
        bm[bit / 8] |= 1u8 << (bit % 8);
    }
    io.write_at(heap_off + u64::from(l.bitmap_first - 2) * cb_u64, &bm)?;

    // Compressed Up-case Table.
    let upcase_csum = table_checksum(&l.upcase_bytes);
    io.write_at(
        heap_off + u64::from(l.upcase_first - 2) * cb_u64,
        &l.upcase_bytes,
    )?;

    // Root Directory: Volume Label (0x83 or empty 0x03), Allocation Bitmap (0x81), Up-case (0x82).
    let mut root = vec![0u8; l.cluster_bytes as usize];
    if let Some(ref lbl) = l.label {
        let units: Vec<u16> = lbl.encode_utf16().take(EXFAT_LABEL_MAX_CHARS).collect();
        root[EX_TYPE] = EX_LABEL;
        root[EX_LABEL_LENGTH] = units.len() as u8;
        for (i, u) in units.iter().enumerate() {
            let off = EX_LABEL_CHARS + i * 2;
            root[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
    } else {
        root[EX_TYPE] = 0x03; // unused volume label slot
    }

    let bm_off = DIR_ENTRY;
    root[bm_off + EX_TYPE] = EX_BITMAP;
    root[bm_off + 1] = 0; // BitmapFlags: FAT 0
    root[bm_off + EX_FIRST_CLUSTER..bm_off + EX_FIRST_CLUSTER + 4]
        .copy_from_slice(&l.bitmap_first.to_le_bytes());
    root[bm_off + EX_DATA_LENGTH..bm_off + EX_DATA_LENGTH + 8]
        .copy_from_slice(&l.bitmap_len.to_le_bytes());

    let up_off = 2 * DIR_ENTRY;
    root[up_off + EX_TYPE] = EX_UPCASE;
    root[up_off + EX_UPCASE_CHECKSUM..up_off + EX_UPCASE_CHECKSUM + 4]
        .copy_from_slice(&upcase_csum.to_le_bytes());
    root[up_off + EX_FIRST_CLUSTER..up_off + EX_FIRST_CLUSTER + 4]
        .copy_from_slice(&l.upcase_first.to_le_bytes());
    root[up_off + EX_DATA_LENGTH..up_off + EX_DATA_LENGTH + 8]
        .copy_from_slice(&(l.upcase_bytes.len() as u64).to_le_bytes());

    io.write_at(heap_off + u64::from(l.root_cluster - 2) * cb_u64, &root)?;
    Ok(to_plan(&l, part_len))
}
