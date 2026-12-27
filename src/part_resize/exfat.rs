//! Pure-Rust offline resizer for exFAT volumes (grow and tail-relocating shrink).

use super::{
    SliceIo, format_utf16_name, le16, le32, le64, put_le16, put_le32, put_le64, read_stream_slice,
    types::ResizePlan, write_stream_slice,
};
use crate::{
    error::{Error, Result},
    fs_fat::{exfat::set_checksum, layout::*},
};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    path::Path,
};

const EXFAT_MAX_CLUSTERS: u64 = 0xffff_fff5;
const EXFAT_EOC: u32 = 0xffff_ffff;
const EXFAT_DIRTY_FLAG: u16 = 0x0002;
const MAX_DIRS: usize = 262_144;
const MAX_DEPTH: usize = 128;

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
        Some(s) if !s.is_empty() && s.len() % 4 == 0 => s
            .as_chunks::<4>()
            .0
            .iter()
            .all(|c| u32::from_le_bytes(*c) == sum),
        _ => false,
    }
}

#[derive(Clone)]
struct ExfatBoot {
    bps: u64,
    spc: u64,
    cluster_bytes: u64,
    volume_length: u64,
    fat_offset: u64,
    fat_length: u64,
    heap_offset: u64,
    clusters: u32,
    root_cluster: u32,
    #[allow(dead_code)]
    num_fats: u8,
    active_fat: u8,
    fat_capacity_clusters: u64,
    main_region: Vec<u8>,
}

impl ExfatBoot {
    fn old_limit(&self) -> u32 {
        self.clusters.saturating_add(2)
    }

    fn heap_bytes(&self) -> u64 {
        self.heap_offset.saturating_mul(self.bps)
    }

    fn active_fat_bytes_offset(&self) -> Result<u64> {
        u64::from(self.active_fat)
            .checked_mul(self.fat_length)
            .and_then(|s| s.checked_add(self.fat_offset))
            .and_then(|s| s.checked_mul(self.bps))
            .ok_or_else(|| Error::Invalid("exFAT FAT offset overflows".into()))
    }

    fn cluster_offset(&self, cluster: u32) -> Result<u64> {
        if cluster < 2 || u64::from(cluster) >= u64::from(self.clusters) + 2 {
            return Err(Error::Invalid(format!(
                "exFAT cluster {cluster} out of range (2..{})",
                u64::from(self.clusters) + 2
            )));
        }
        u64::from(cluster - 2)
            .checked_mul(self.cluster_bytes)
            .and_then(|o| o.checked_add(self.heap_bytes()))
            .ok_or_else(|| Error::Invalid("exFAT cluster offset overflows".into()))
    }

    fn max_bytes(&self) -> u64 {
        let max_c = self.fat_capacity_clusters.min(EXFAT_MAX_CLUSTERS);
        self.heap_offset
            .saturating_add(max_c.saturating_mul(self.spc))
            .saturating_mul(self.bps)
    }
}

#[derive(Clone)]
struct DirRec {
    #[allow(dead_code)]
    id: usize,
    path: String,
    clusters: Vec<u32>,
}

#[derive(Clone)]
enum EntryKind {
    FileSet {
        dir_id: usize,
        stream_off: u64,
        set_len: usize,
        no_fat_chain: bool,
    },
    Bitmap {
        entry_off: u64,
    },
    Upcase {
        entry_off: u64,
    },
    Root,
}

#[derive(Clone)]
struct ExfatStream {
    path: String,
    kind: EntryKind,
    clusters: Vec<u32>,
}

struct ExfatSnapshot {
    boot: ExfatBoot,
    fat: Vec<u32>,
    dirs: Vec<DirRec>,
    streams: Vec<ExfatStream>,
    bitmap_stream_idx: usize,
    warnings: Vec<String>,
    bad_clusters: Vec<u32>,
}

struct PreparedExfat {
    plan: ResizePlan,
    snap: ExfatSnapshot,
    new_volume_sectors: u64,
    new_clusters: u32,
    new_bm_bytes: u64,
    new_bm_clusters: usize,
    moves: Vec<(u32, u32)>,
    remap: HashMap<u32, u32>,
    trimmed_bitmap_clusters: Vec<u32>,
    grown_bitmap_clusters: Vec<u32>,
}

fn read_boot(io: &mut SliceIo, current_len: u64) -> Result<(ExfatBoot, Vec<String>)> {
    if current_len < 512 {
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
        return Err(Error::Invalid("invalid exFAT sector/cluster shifts".into()));
    }
    let bps = 1u64 << sector_shift;
    let spc = 1u64 << cluster_shift;
    let cluster_bytes = bps.saturating_mul(spc);
    let region_bytes = usize::try_from(EXFAT_BACKUP_REGION.saturating_mul(bps))
        .map_err(|_| Error::Invalid("exFAT boot region size overflows".into()))?;
    let main_region = io.read_vec(0, region_bytes)?;
    if !boot_region_valid(&main_region, bps as usize) {
        return Err(Error::Invalid(
            "EXFAT_BOOT_CHECKSUM_BAD: main exFAT boot region checksum is invalid".into(),
        ));
    }
    let mut warnings = Vec::new();
    let backup_region = io.read_vec(region_bytes as u64, region_bytes)?;
    if !boot_region_valid(&backup_region, bps as usize) {
        warnings.push(
            "exFAT backup boot region checksum was invalid; it will be rewritten on apply".into(),
        );
    }
    let flags = le16(&main_region, EXFAT_VOLUME_FLAGS).unwrap_or(0);
    if flags & EXFAT_DIRTY_FLAG != 0 {
        return Err(Error::Invalid(
            "DIRTY_FILESYSTEM: exFAT VolumeDirty flag is set; run fsck.exfat before resizing"
                .into(),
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
        return Err(Error::Invalid("invalid exFAT boot geometry".into()));
    }
    let fats_end = fat_offset
        .checked_add(
            fat_length
                .checked_mul(u64::from(num_fats))
                .ok_or_else(|| Error::Invalid("exFAT FAT region size overflows".into()))?,
        )
        .ok_or_else(|| Error::Invalid("exFAT FAT end overflows".into()))?;
    if heap_offset < fats_end {
        return Err(Error::Invalid("exFAT heap overlaps FAT region".into()));
    }
    let heap_end = heap_offset
        .checked_add(
            u64::from(clusters)
                .checked_mul(spc)
                .ok_or_else(|| Error::Invalid("exFAT data sectors overflow".into()))?,
        )
        .ok_or_else(|| Error::Invalid("exFAT volume end overflows".into()))?;
    if volume_length < heap_end {
        return Err(Error::Invalid(
            "exFAT volume length smaller than heap + cluster count".into(),
        ));
    }
    let volume_bytes = volume_length
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("exFAT volume bytes overflow".into()))?;
    if volume_bytes > current_len {
        return Err(Error::Invalid(format!(
            "exFAT VolumeLength claims {volume_bytes} bytes, exceeding partition slice length {current_len}"
        )));
    }
    let fat_bytes = fat_length
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("exFAT FAT bytes overflow".into()))?;
    let fat_entries_total = fat_bytes / 4;
    if fat_entries_total < u64::from(clusters) + 2 {
        return Err(Error::Invalid(
            "exFAT FAT is smaller than cluster count requires".into(),
        ));
    }
    let active_fat = if num_fats == 2 {
        warnings.push(
            "TexFAT volume detected (2 FATs); only the active FAT and its bitmap are updated"
                .into(),
        );
        (flags & 1) as u8
    } else {
        0
    };
    Ok((
        ExfatBoot {
            bps,
            spc,
            cluster_bytes,
            volume_length,
            fat_offset,
            fat_length,
            heap_offset,
            clusters,
            root_cluster,
            num_fats,
            active_fat,
            fat_capacity_clusters: fat_entries_total.saturating_sub(2),
            main_region,
        },
        warnings,
    ))
}

fn read_fat(io: &mut SliceIo, boot: &ExfatBoot) -> Result<Vec<u32>> {
    let entries = boot.old_limit() as usize;
    let byte_len = entries
        .checked_mul(4)
        .ok_or_else(|| Error::Invalid("exFAT FAT read size overflows".into()))?;
    let off = boot.active_fat_bytes_offset()?;
    let bytes = io.read_vec(off, byte_len)?;
    let mut out = Vec::with_capacity(entries);
    for chunk in bytes.as_chunks::<4>().0 {
        out.push(u32::from_le_bytes(*chunk));
    }
    Ok(out)
}

fn follow_fat_chain(
    boot: &ExfatBoot,
    fat: &[u32],
    first: u32,
    expected: Option<u64>,
) -> Result<Vec<u32>> {
    let limit = boot.old_limit();
    if first < 2 || first >= limit {
        return Err(Error::Invalid(format!(
            "exFAT cluster chain starts out of range: {first}"
        )));
    }
    // Single-cluster system streams (bitmap/up-case) may omit EOC in some images.
    if expected == Some(1) {
        let raw = fat.get(first as usize).copied().unwrap_or(0);
        if raw == 0 || raw == EXFAT_EOC {
            return Ok(vec![first]);
        }
    }
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = first;
    loop {
        if !seen.insert(cur) {
            return Err(Error::Invalid(format!(
                "exFAT cluster chain cycle at cluster {cur}"
            )));
        }
        chain.push(cur);
        if chain.len() as u64 > u64::from(boot.clusters) {
            return Err(Error::Invalid(
                "exFAT cluster chain exceeds volume size".into(),
            ));
        }
        let raw = fat
            .get(cur as usize)
            .copied()
            .ok_or_else(|| Error::Invalid(format!("exFAT FAT entry {cur} out of range")))?;
        if raw == EXFAT_EOC {
            return Ok(chain);
        }
        if raw == 0 {
            return Err(Error::Invalid(format!(
                "exFAT cluster chain cut at free entry {cur}"
            )));
        }
        if raw == EXFAT_BAD {
            return Err(Error::Invalid(format!(
                "exFAT cluster chain hits bad cluster {cur}"
            )));
        }
        if raw < 2 || raw >= limit {
            return Err(Error::Invalid(format!(
                "exFAT FAT next entry {raw} out of range (from {cur})"
            )));
        }
        cur = raw;
    }
}

fn contiguous_clusters(boot: &ExfatBoot, first: u32, len_bytes: u64) -> Result<Vec<u32>> {
    if len_bytes == 0 || first == 0 {
        return Ok(Vec::new());
    }
    let count = len_bytes.div_ceil(boot.cluster_bytes);
    let end = u64::from(first)
        .checked_add(count)
        .ok_or_else(|| Error::Invalid("exFAT contiguous run overflows".into()))?;
    if first < 2 || end > u64::from(boot.old_limit()) {
        return Err(Error::Invalid(format!(
            "exFAT contiguous run [{first}, {end}) out of range"
        )));
    }
    let mut out = Vec::with_capacity(count as usize);
    for c in first..end as u32 {
        out.push(c);
    }
    Ok(out)
}

fn bitmap_get(bm: &[u8], cluster: u32) -> bool {
    let Some(bit) = cluster.checked_sub(2) else {
        return true;
    };
    bm.get((bit / 8) as usize)
        .is_none_or(|b| (b >> (bit % 8)) & 1 != 0)
}

fn bitmap_set(bm: &mut [u8], cluster: u32, used: bool) {
    if let Some(bit) = cluster.checked_sub(2)
        && let Some(byte) = bm.get_mut((bit / 8) as usize)
    {
        let mask = 1u8 << (bit % 8);
        if used {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

fn claim(claimed: &mut [bool], c: u32, path: &str) -> Result<()> {
    let slot = claimed
        .get_mut(c as usize)
        .ok_or_else(|| Error::Invalid(format!("exFAT cluster {c} out of range for {path}")))?;
    if *slot {
        return Err(Error::Invalid(format!(
            "CROSS_LINKED: exFAT cluster {c} claimed twice (detected at {path})"
        )));
    }
    *slot = true;
    Ok(())
}

fn snapshot_exfat(io: &mut SliceIo, current_len: u64) -> Result<ExfatSnapshot> {
    let (boot, warnings) = read_boot(io, current_len)?;
    let fat = read_fat(io, &boot)?;
    let old_limit = boot.old_limit() as usize;
    let mut claimed = vec![false; old_limit];
    let mut dirs: Vec<DirRec> = Vec::new();
    let mut streams: Vec<ExfatStream> = Vec::new();
    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();

    let root_clusters = follow_fat_chain(&boot, &fat, boot.root_cluster, None)?;
    for &c in &root_clusters {
        claim(&mut claimed, c, "/")?;
    }
    visited_dirs.insert(boot.root_cluster);
    dirs.push(DirRec {
        id: 0,
        path: "/".into(),
        clusters: root_clusters.clone(),
    });
    streams.push(ExfatStream {
        path: "/".into(),
        kind: EntryKind::Root,
        clusters: root_clusters,
    });
    queue.push_back((0, 0));

    let mut bitmap_stream_idx: Option<usize> = None;
    let mut bitmap_bytes: Option<Vec<u8>> = None;

    while let Some((dir_id, depth)) = queue.pop_front() {
        if dirs.len() > MAX_DIRS {
            return Err(Error::Invalid("exFAT directory count exceeds bound".into()));
        }
        if depth > MAX_DEPTH {
            return Err(Error::Invalid(
                "exFAT directory nesting exceeds bound".into(),
            ));
        }
        let dir_rec = dirs[dir_id].clone();
        let total_bytes = dir_rec
            .clusters
            .len()
            .checked_mul(boot.cluster_bytes as usize)
            .ok_or_else(|| Error::Invalid("exFAT directory buffer size overflows".into()))?;
        let buf = read_stream_slice(
            io,
            boot.heap_bytes(),
            boot.cluster_bytes,
            &dir_rec.clusters,
            0,
            total_bytes,
        )?;
        let count = buf.len() / DIR_ENTRY;
        let mut i = 0usize;
        while i < count {
            let off = i * DIR_ENTRY;
            let Some(e) = buf.get(off..off + DIR_ENTRY) else {
                break;
            };
            let entry_type = e.first().copied().unwrap_or(0);
            if entry_type == 0x00 {
                break;
            }
            if entry_type & EX_IN_USE == 0 {
                i += 1;
                continue;
            }
            if dir_id == 0 && entry_type == EX_BITMAP {
                let bm_flags = e.get(1).copied().unwrap_or(0);
                if (bm_flags & 1) == boot.active_fat {
                    let first = le32(e, EX_FIRST_CLUSTER).unwrap_or(0);
                    let len = le64(e, EX_DATA_LENGTH).unwrap_or(0);
                    let expected_len = u64::from(boot.clusters).div_ceil(8);
                    if len < expected_len {
                        return Err(Error::Invalid(format!(
                            "exFAT Allocation Bitmap too small ({len} < {expected_len} bytes)"
                        )));
                    }
                    let needed = len.div_ceil(boot.cluster_bytes);
                    let chain = follow_fat_chain(&boot, &fat, first, Some(needed))?;
                    if (chain.len() as u64) < needed {
                        return Err(Error::Invalid(
                            "exFAT Allocation Bitmap chain shorter than DataLength".into(),
                        ));
                    }
                    for &c in &chain {
                        claim(&mut claimed, c, "[Allocation Bitmap]")?;
                    }
                    let bm_total = chain.len() * boot.cluster_bytes as usize;
                    let bm_buf = read_stream_slice(
                        io,
                        boot.heap_bytes(),
                        boot.cluster_bytes,
                        &chain,
                        0,
                        bm_total,
                    )?;
                    bitmap_bytes = Some(bm_buf);
                    let idx = streams.len();
                    streams.push(ExfatStream {
                        path: "[Allocation Bitmap]".into(),
                        kind: EntryKind::Bitmap {
                            entry_off: off as u64,
                        },
                        clusters: chain,
                    });
                    bitmap_stream_idx = Some(idx);
                }
                i += 1;
                continue;
            }
            if dir_id == 0 && entry_type == EX_UPCASE {
                let first = le32(e, EX_FIRST_CLUSTER).unwrap_or(0);
                let len = le64(e, EX_DATA_LENGTH).unwrap_or(0);
                if first != 0 && len > 0 {
                    let needed = len.div_ceil(boot.cluster_bytes);
                    let chain = follow_fat_chain(&boot, &fat, first, Some(needed))?;
                    if (chain.len() as u64) < needed {
                        return Err(Error::Invalid(
                            "exFAT Up-case Table chain shorter than DataLength".into(),
                        ));
                    }
                    for &c in &chain {
                        claim(&mut claimed, c, "[Up-case Table]")?;
                    }
                    streams.push(ExfatStream {
                        path: "[Up-case Table]".into(),
                        kind: EntryKind::Upcase {
                            entry_off: off as u64,
                        },
                        clusters: chain,
                    });
                }
                i += 1;
                continue;
            }
            if entry_type == EX_FILE {
                let secondary = usize::from(e.get(EX_SECONDARY_COUNT).copied().unwrap_or(0));
                if !(2..=18).contains(&secondary) || i + secondary >= count {
                    return Err(Error::Invalid(format!(
                        "broken exFAT entry set in {} at offset {off}",
                        dir_rec.path
                    )));
                }
                let set_len = (1 + secondary) * DIR_ENTRY;
                let raw_set = buf
                    .get(off..off + set_len)
                    .ok_or_else(|| Error::Invalid("truncated exFAT entry set".into()))?;
                let stream_e = raw_set
                    .get(DIR_ENTRY..2 * DIR_ENTRY)
                    .ok_or_else(|| Error::Invalid("missing exFAT stream extension".into()))?;
                if stream_e.first().copied() != Some(EX_STREAM) {
                    return Err(Error::Invalid(format!(
                        "exFAT entry set missing stream extension in {}",
                        dir_rec.path
                    )));
                }
                let name_len = usize::from(stream_e.get(EX_NAME_LENGTH).copied().unwrap_or(0));
                let name_entries = name_len.div_ceil(EX_NAME_PER_ENTRY);
                if name_len == 0 || name_entries + 1 > secondary {
                    return Err(Error::Invalid("invalid exFAT name length".into()));
                }
                let mut units = Vec::with_capacity(name_len);
                for k in 0..name_entries {
                    let ne = raw_set
                        .get((2 + k) * DIR_ENTRY..(3 + k) * DIR_ENTRY)
                        .ok_or_else(|| Error::Invalid("missing exFAT file name entry".into()))?;
                    if ne.first().copied() != Some(EX_NAME) {
                        return Err(Error::Invalid("unexpected entry type in exFAT set".into()));
                    }
                    for c in 0..EX_NAME_PER_ENTRY {
                        if units.len() < name_len {
                            units.push(le16(ne, EX_NAME_CHARS + 2 * c).unwrap_or(0));
                        }
                    }
                }
                let name = format_utf16_name(&units);
                let path = if dir_rec.path == "/" {
                    format!("/{name}")
                } else {
                    format!("{}/{name}", dir_rec.path)
                };
                let flags = stream_e.get(EX_FLAGS).copied().unwrap_or(0);
                let no_fat_chain = flags & EX_NO_FAT_CHAIN != 0;
                let first_cluster = le32(stream_e, EX_FIRST_CLUSTER).unwrap_or(0);
                let data_len = le64(stream_e, EX_DATA_LENGTH).unwrap_or(0);
                let is_dir = le16(e, EX_ATTRIBUTES).unwrap_or(0) & 0x10 != 0;
                let clusters = if first_cluster == 0 || data_len == 0 {
                    Vec::new()
                } else if no_fat_chain {
                    contiguous_clusters(&boot, first_cluster, data_len)?
                } else {
                    let chain = follow_fat_chain(&boot, &fat, first_cluster, None)?;
                    let expected = data_len.div_ceil(boot.cluster_bytes);
                    if (chain.len() as u64) < expected {
                        return Err(Error::Invalid(format!(
                            "exFAT chain for {path} shorter than DataLength ({} < {expected} clusters)",
                            chain.len()
                        )));
                    }
                    chain
                };
                for &c in &clusters {
                    claim(&mut claimed, c, &path)?;
                }
                if is_dir && !clusters.is_empty() {
                    if !visited_dirs.insert(clusters[0]) {
                        return Err(Error::Invalid(format!(
                            "CROSS_LINKED: exFAT directory {path} shares starting cluster {}",
                            clusters[0]
                        )));
                    }
                    let id = dirs.len();
                    dirs.push(DirRec {
                        id,
                        path: path.clone(),
                        clusters: clusters.clone(),
                    });
                    queue.push_back((id, depth + 1));
                }
                streams.push(ExfatStream {
                    path,
                    kind: EntryKind::FileSet {
                        dir_id,
                        stream_off: off as u64,
                        set_len,
                        no_fat_chain,
                    },
                    clusters,
                });
                i += 1 + secondary;
                continue;
            }
            i += 1;
        }
    }

    let bitmap_stream_idx = bitmap_stream_idx.ok_or_else(|| {
        Error::Invalid("exFAT root directory lacks active Allocation Bitmap".into())
    })?;
    let bm = bitmap_bytes
        .ok_or_else(|| Error::Invalid("exFAT Allocation Bitmap bytes missing".into()))?;

    let mut bad_clusters = Vec::new();
    for idx in 2..old_limit {
        let c = idx as u32;
        let is_bad = fat.get(idx).copied() == Some(EXFAT_BAD);
        let is_claimed = claimed.get(idx).copied().unwrap_or(false);
        let is_bm_used = bitmap_get(&bm, c);
        if is_bad {
            bad_clusters.push(c);
            continue;
        }
        if is_claimed && !is_bm_used {
            return Err(Error::Invalid(format!(
                "BITMAP_MISMATCH: live cluster {c} is marked free in exFAT Allocation Bitmap"
            )));
        }
        if is_bm_used && !is_claimed {
            return Err(Error::Invalid(format!(
                "ORPHAN_CLUSTERS: cluster {c} is marked used in exFAT Allocation Bitmap but unreferenced; run fsck.exfat before resizing"
            )));
        }
    }

    Ok(ExfatSnapshot {
        boot,
        fat,
        dirs,
        streams,
        bitmap_stream_idx,
        warnings,
        bad_clusters,
    })
}

fn is_contiguous(clusters: &[u32]) -> bool {
    clusters.windows(2).all(|w| w[1] == w[0].saturating_add(1))
}

fn compute_min_clusters(snap: &ExfatSnapshot) -> u64 {
    let non_bm_used: u64 = snap
        .streams
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != snap.bitmap_stream_idx)
        .map(|(_, s)| s.clusters.len() as u64)
        .sum();
    let bad_set: HashSet<u32> = snap.bad_clusters.iter().copied().collect();
    let mut min_c = non_bm_used.max(1);
    for _ in 0..4 {
        let bm_clusters = min_c.div_ceil(8).div_ceil(snap.boot.cluster_bytes).max(1);
        let need_slots = non_bm_used.saturating_add(bm_clusters);
        let mut usable = 0u64;
        let mut c = 2u32;
        while usable < need_slots {
            if !bad_set.contains(&c) {
                usable += 1;
            }
            c = c.saturating_add(1);
        }
        let next_min = u64::from(c.saturating_sub(2)).max(1);
        if next_min == min_c {
            break;
        }
        min_c = next_min;
    }
    min_c
}

fn prepare_exfat(io: &mut SliceIo, current_len: u64, target_len: u64) -> Result<PreparedExfat> {
    let mut snap = snapshot_exfat(io, current_len)?;
    let boot = &snap.boot;
    let min_clusters = compute_min_clusters(&snap);
    let min_bytes = boot
        .heap_offset
        .saturating_add(min_clusters.saturating_mul(boot.spc))
        .saturating_mul(boot.bps);
    let max_bytes = boot.max_bytes();

    let new_volume_sectors = target_len / boot.bps;
    let new_data_sectors = new_volume_sectors
        .checked_sub(boot.heap_offset)
        .ok_or_else(|| {
            Error::Invalid(format!(
                "target {target_len} bytes is smaller than exFAT headers (min_bytes={min_bytes})"
            ))
        })?;
    let new_clusters_u64 = new_data_sectors / boot.spc;
    if new_clusters_u64 < 1 {
        return Err(Error::Invalid(format!(
            "INSUFFICIENT_SPACE: target {target_len} bytes leaves zero clusters (min_bytes={min_bytes})"
        )));
    }
    if new_clusters_u64 > EXFAT_MAX_CLUSTERS {
        return Err(Error::Invalid(format!(
            "FAT_TABLE_LIMIT: target cluster count {new_clusters_u64} exceeds exFAT limit (max_bytes={max_bytes})"
        )));
    }
    if new_clusters_u64 > boot.fat_capacity_clusters {
        return Err(Error::Invalid(format!(
            "FAT_TABLE_LIMIT: existing exFAT FAT ({} sectors) holds at most {} clusters (max_bytes={max_bytes}), cannot grow to {new_clusters_u64} clusters without shifting data",
            boot.fat_length, boot.fat_capacity_clusters
        )));
    }
    let new_clusters = u32::try_from(new_clusters_u64)
        .map_err(|_| Error::Invalid("target exFAT cluster count overflows".into()))?;
    let new_limit = new_clusters.saturating_add(2);
    let new_bm_bytes = u64::from(new_clusters).div_ceil(8);
    let new_bm_clusters = usize::try_from(new_bm_bytes.div_ceil(boot.cluster_bytes))
        .map_err(|_| Error::Invalid("exFAT bitmap cluster count overflows".into()))?;

    if new_volume_sectors == boot.volume_length && new_clusters == boot.clusters {
        let plan = ResizePlan {
            filesystem: "exfat",
            direction: "noop",
            current_bytes: current_len,
            target_bytes: new_volume_sectors * boot.bps,
            min_bytes,
            max_bytes: Some(max_bytes),
            unit_bytes: boot.cluster_bytes,
            relocated_units: 0,
            relocated_inodes: 0,
            affected_files: Vec::new(),
            warnings: snap.warnings.clone(),
        };
        return Ok(PreparedExfat {
            plan,
            snap,
            new_volume_sectors,
            new_clusters,
            new_bm_bytes,
            new_bm_clusters,
            moves: Vec::new(),
            remap: HashMap::new(),
            trimmed_bitmap_clusters: Vec::new(),
            grown_bitmap_clusters: Vec::new(),
        });
    }

    if new_volume_sectors > boot.volume_length {
        let old_bm_len = snap.streams[snap.bitmap_stream_idx].clusters.len();
        let extra = new_bm_clusters.saturating_sub(old_bm_len);
        let mut grown_bitmap_clusters = Vec::new();
        if extra > 0 {
            let mut occupied: HashSet<u32> = snap
                .streams
                .iter()
                .flat_map(|s| s.clusters.iter().copied())
                .collect();
            occupied.extend(snap.bad_clusters.iter().copied());
            for c in 2..new_limit {
                if grown_bitmap_clusters.len() == extra {
                    break;
                }
                if !occupied.contains(&c) {
                    grown_bitmap_clusters.push(c);
                }
            }
            if grown_bitmap_clusters.len() < extra {
                return Err(Error::Invalid(format!(
                    "INSUFFICIENT_SPACE: need {extra} free cluster(s) to grow exFAT Allocation Bitmap, only {} available",
                    grown_bitmap_clusters.len()
                )));
            }
        }
        let plan = ResizePlan {
            filesystem: "exfat",
            direction: "grow",
            current_bytes: current_len,
            target_bytes: new_volume_sectors * boot.bps,
            min_bytes,
            max_bytes: Some(max_bytes),
            unit_bytes: boot.cluster_bytes,
            relocated_units: 0,
            relocated_inodes: 0,
            affected_files: Vec::new(),
            warnings: snap.warnings.clone(),
        };
        return Ok(PreparedExfat {
            plan,
            snap,
            new_volume_sectors,
            new_clusters,
            new_bm_bytes,
            new_bm_clusters,
            moves: Vec::new(),
            remap: HashMap::new(),
            trimmed_bitmap_clusters: Vec::new(),
            grown_bitmap_clusters,
        });
    }

    // Shrink path: trim unneeded trailing Allocation Bitmap clusters before computing tail moves.
    let mut trimmed_bitmap_clusters = Vec::new();
    {
        let bm_clusters = &snap.streams[snap.bitmap_stream_idx].clusters;
        if bm_clusters.len() > new_bm_clusters {
            trimmed_bitmap_clusters.extend_from_slice(&bm_clusters[new_bm_clusters..]);
        }
    }
    let bad_set: HashSet<u32> = snap.bad_clusters.iter().copied().collect();
    let mut active_live: HashSet<u32> = HashSet::new();
    for (idx, s) in snap.streams.iter().enumerate() {
        let take = if idx == snap.bitmap_stream_idx {
            s.clusters.len().min(new_bm_clusters)
        } else {
            s.clusters.len()
        };
        for &c in s.clusters.iter().take(take) {
            active_live.insert(c);
        }
    }

    let mut free_head = Vec::new();
    for c in 2..new_limit {
        if !active_live.contains(&c) && !bad_set.contains(&c) {
            free_head.push(c);
        }
    }
    let mut tail_live: Vec<u32> = active_live
        .iter()
        .copied()
        .filter(|&c| c >= new_limit)
        .collect();
    tail_live.sort_unstable();

    let tail_bad = bad_set.iter().filter(|&&c| c >= new_limit).count();
    if tail_bad > 0 {
        snap.warnings.push(format!(
            "{tail_bad} bad cluster(s) beyond new end were dropped during exFAT shrink"
        ));
    }
    if tail_live.len() > free_head.len() {
        return Err(Error::Invalid(format!(
            "INSUFFICIENT_SPACE: need {} free head clusters to relocate {} tail clusters, only {} available (min_bytes={min_bytes})",
            tail_live.len(),
            tail_live.len(),
            free_head.len()
        )));
    }
    let mut moves = Vec::with_capacity(tail_live.len());
    let mut remap = HashMap::with_capacity(tail_live.len());
    for (&old_c, &new_c) in tail_live.iter().zip(free_head.iter()) {
        moves.push((old_c, new_c));
        remap.insert(old_c, new_c);
    }

    let mut affected = BTreeSet::new();
    for (idx, s) in snap.streams.iter().enumerate() {
        let take = if idx == snap.bitmap_stream_idx {
            s.clusters.len().min(new_bm_clusters)
        } else {
            s.clusters.len()
        };
        if s.clusters.iter().take(take).any(|c| remap.contains_key(c)) {
            affected.insert(s.path.clone());
        }
    }
    let affected_files: Vec<String> = affected.into_iter().collect();
    let plan = ResizePlan {
        filesystem: "exfat",
        direction: "shrink",
        current_bytes: current_len,
        target_bytes: new_volume_sectors * boot.bps,
        min_bytes,
        max_bytes: Some(max_bytes),
        unit_bytes: boot.cluster_bytes,
        relocated_units: moves.len() as u64,
        relocated_inodes: affected_files.len() as u64,
        affected_files,
        warnings: snap.warnings.clone(),
    };
    Ok(PreparedExfat {
        plan,
        snap,
        new_volume_sectors,
        new_clusters,
        new_bm_bytes,
        new_bm_clusters,
        moves,
        remap,
        trimmed_bitmap_clusters,
        grown_bitmap_clusters: Vec::new(),
    })
}

fn map_c(remap: &HashMap<u32, u32>, c: u32) -> u32 {
    remap.get(&c).copied().unwrap_or(c)
}

fn write_fat_chain(fat: &mut [u32], clusters: &[u32]) -> Result<()> {
    for (i, &c) in clusters.iter().enumerate() {
        let next = clusters.get(i + 1).copied().unwrap_or(EXFAT_EOC);
        let slot = fat
            .get_mut(c as usize)
            .ok_or_else(|| Error::Invalid(format!("FAT index {c} out of range")))?;
        *slot = next;
    }
    Ok(())
}

fn flush_fat(io: &mut SliceIo, boot: &ExfatBoot, fat: &[u32]) -> Result<()> {
    let mut bytes = Vec::with_capacity(fat.len() * 4);
    for &v in fat {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    let off = boot.active_fat_bytes_offset()?;
    io.write_at(off, &bytes)?;
    Ok(())
}

fn write_boot_regions(
    io: &mut SliceIo,
    boot: &ExfatBoot,
    new_volume_sectors: u64,
    new_clusters: u32,
    new_root: u32,
    percent_in_use: u8,
) -> Result<()> {
    let bps = boot.bps as usize;
    let mut region = boot.main_region.clone();
    put_le64(&mut region, EXFAT_VOLUME_LENGTH, new_volume_sectors)?;
    put_le32(&mut region, EXFAT_CLUSTER_COUNT, new_clusters)?;
    put_le32(&mut region, EXFAT_ROOT_CLUSTER, new_root)?;
    if let Some(p) = region.get_mut(EXFAT_PERCENT_IN_USE) {
        *p = percent_in_use.min(100);
    }
    let sum = boot_checksum(&region, bps);
    let chk_start = 11 * bps;
    for chunk in region
        .get_mut(chk_start..chk_start + bps)
        .ok_or_else(|| Error::Invalid("exFAT checksum sector out of bounds".into()))?
        .as_chunks_mut::<4>()
        .0
    {
        chunk.copy_from_slice(&sum.to_le_bytes());
    }
    // Write main region (sectors 0..12) and mirror verbatim to backup region (sectors 12..24).
    let sector0 = region
        .get(..bps)
        .ok_or_else(|| Error::Invalid("exFAT sector 0 out of bounds".into()))?;
    let sector11 = region
        .get(chk_start..chk_start + bps)
        .ok_or_else(|| Error::Invalid("exFAT sector 11 out of bounds".into()))?;
    io.write_at(0, sector0)?;
    io.write_at(chk_start as u64, sector11)?;
    io.write_at(EXFAT_BACKUP_REGION * boot.bps, &region)?;
    Ok(())
}

/// Inspect an exFAT volume inside `[offset, offset + current_len)` and compute a read-only
/// resize plan for `target_len`. Never writes to `path`.
///
/// Errors if the boot region checksum is invalid, the volume is dirty (`DIRTY_FILESYSTEM`),
/// live chains are cross-linked or inconsistent with the Allocation Bitmap, orphan clusters
/// exist, FAT capacity is exceeded (`FAT_TABLE_LIMIT`), or free head space is insufficient
/// (`INSUFFICIENT_SPACE`).
pub(crate) fn plan_exfat(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let mut io = SliceIo::open_ro(path, offset, current_len)?;
    Ok(prepare_exfat(&mut io, current_len, target_len)?.plan)
}

/// Validate and apply an offline exFAT resize over `[offset, offset + current_len)`.
///
/// Validates strictly read-only first so refused operations and no-ops write 0 bytes.
/// For grows, the backing file must already cover `[offset, offset + target_len)`.
pub(crate) fn apply_exfat(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let prepared = {
        let mut ro = SliceIo::open_ro(path, offset, current_len)?;
        prepare_exfat(&mut ro, current_len, target_len)?
    };
    if prepared.plan.direction == "noop" {
        return Ok(prepared.plan);
    }
    let slice_rw_len = current_len.max(prepared.plan.target_bytes);
    let required_end = offset
        .checked_add(slice_rw_len)
        .ok_or_else(|| Error::Invalid("target partition offset + length overflows".into()))?;
    let file_len = SliceIo::file_len(path)?;
    if required_end > file_len {
        return Err(Error::Invalid(format!(
            "target range [{offset}, {required_end}) exceeds backing file length {file_len}"
        )));
    }

    let mut io = SliceIo::open_rw(path, offset, slice_rw_len)?;
    let boot = &prepared.snap.boot;
    let new_limit = prepared.new_clusters.saturating_add(2);

    if prepared.plan.direction == "shrink" {
        // 1. Copy every relocated tail cluster payload to its free head destination.
        let mut buf = vec![0u8; boot.cluster_bytes as usize];
        for &(old_c, new_c) in &prepared.moves {
            let src = boot.cluster_offset(old_c)?;
            let dst = boot.cluster_offset(new_c)?;
            io.read_at(src, &mut buf)?;
            io.write_at(dst, &buf)?;
        }
        io.sync()?;

        // 2. Build updated FAT, updated directory entries (incl. NoFatChain conversion & SetChecksum),
        //    and updated Allocation Bitmap.
        let mut new_fat = prepared.snap.fat.clone();
        let mapped_root_clusters: Vec<u32> = prepared.snap.dirs[0]
            .clusters
            .iter()
            .map(|&c| map_c(&prepared.remap, c))
            .collect();
        let mut new_bm_clusters = Vec::new();
        let mut used_in_new: Vec<u32> = Vec::new();

        for (s_idx, s) in prepared.snap.streams.iter().enumerate() {
            let raw_clusters: &[u32] = if s_idx == prepared.snap.bitmap_stream_idx {
                let take = s.clusters.len().min(prepared.new_bm_clusters);
                &s.clusters[..take]
            } else {
                &s.clusters
            };
            let new_clusters_list: Vec<u32> = raw_clusters
                .iter()
                .map(|&c| map_c(&prepared.remap, c))
                .collect();
            let changed = raw_clusters
                .iter()
                .zip(new_clusters_list.iter())
                .any(|(a, b)| a != b);
            used_in_new.extend_from_slice(&new_clusters_list);

            match &s.kind {
                EntryKind::Root => {
                    if changed {
                        write_fat_chain(&mut new_fat, &new_clusters_list)?;
                    }
                }
                EntryKind::Bitmap { entry_off } => {
                    new_bm_clusters = new_clusters_list.clone();
                    let trimmed = s.clusters.len() != new_clusters_list.len();
                    if changed || trimmed || !new_clusters_list.is_empty() {
                        write_fat_chain(&mut new_fat, &new_clusters_list)?;
                    }
                    let mut entry = read_stream_slice(
                        &mut io,
                        boot.heap_bytes(),
                        boot.cluster_bytes,
                        &mapped_root_clusters,
                        *entry_off,
                        DIR_ENTRY,
                    )?;
                    let new_first = new_clusters_list.first().copied().unwrap_or(0);
                    put_le32(&mut entry, EX_FIRST_CLUSTER, new_first)?;
                    put_le64(&mut entry, EX_DATA_LENGTH, prepared.new_bm_bytes)?;
                    write_stream_slice(
                        &mut io,
                        boot.heap_bytes(),
                        boot.cluster_bytes,
                        &mapped_root_clusters,
                        *entry_off,
                        &entry,
                    )?;
                }
                EntryKind::Upcase { entry_off } => {
                    if changed {
                        write_fat_chain(&mut new_fat, &new_clusters_list)?;
                        let mut entry = read_stream_slice(
                            &mut io,
                            boot.heap_bytes(),
                            boot.cluster_bytes,
                            &mapped_root_clusters,
                            *entry_off,
                            DIR_ENTRY,
                        )?;
                        let new_first = new_clusters_list.first().copied().unwrap_or(0);
                        put_le32(&mut entry, EX_FIRST_CLUSTER, new_first)?;
                        write_stream_slice(
                            &mut io,
                            boot.heap_bytes(),
                            boot.cluster_bytes,
                            &mapped_root_clusters,
                            *entry_off,
                            &entry,
                        )?;
                    }
                }
                EntryKind::FileSet {
                    dir_id,
                    stream_off,
                    set_len,
                    no_fat_chain,
                } => {
                    if !changed {
                        continue;
                    }
                    let new_no_fat_chain = *no_fat_chain && is_contiguous(&new_clusters_list);
                    if !new_no_fat_chain {
                        write_fat_chain(&mut new_fat, &new_clusters_list)?;
                    }
                    let mapped_parent: Vec<u32> = prepared.snap.dirs[*dir_id]
                        .clusters
                        .iter()
                        .map(|&c| map_c(&prepared.remap, c))
                        .collect();
                    let mut raw_set = read_stream_slice(
                        &mut io,
                        boot.heap_bytes(),
                        boot.cluster_bytes,
                        &mapped_parent,
                        *stream_off,
                        *set_len,
                    )?;
                    let new_first = new_clusters_list.first().copied().unwrap_or(0);
                    if let Some(stream_e) = raw_set.get_mut(DIR_ENTRY..2 * DIR_ENTRY) {
                        if let Some(flags) = stream_e.get_mut(EX_FLAGS) {
                            if new_no_fat_chain {
                                *flags |= EX_NO_FAT_CHAIN;
                            } else {
                                *flags &= !EX_NO_FAT_CHAIN;
                            }
                        }
                        put_le32(stream_e, EX_FIRST_CLUSTER, new_first)?;
                    }
                    let chk = set_checksum(&raw_set);
                    put_le16(&mut raw_set, EX_SET_CHECKSUM, chk)?;
                    write_stream_slice(
                        &mut io,
                        boot.heap_bytes(),
                        boot.cluster_bytes,
                        &mapped_parent,
                        *stream_off,
                        &raw_set,
                    )?;
                }
            }
        }
        io.sync()?;

        // Zero trimmed bitmap clusters and all FAT entries beyond new_limit.
        for &c in &prepared.trimmed_bitmap_clusters {
            if let Some(slot) = new_fat.get_mut(c as usize) {
                *slot = 0;
            }
        }
        for slot in new_fat.iter_mut().skip(new_limit as usize) {
            *slot = 0;
        }
        flush_fat(&mut io, boot, &new_fat)?;
        io.sync()?;

        // 3. Rebuild and write Allocation Bitmap at its (possibly relocated) clusters.
        let bm_total_bytes = new_bm_clusters.len() * boot.cluster_bytes as usize;
        let mut bm_buf = vec![0u8; bm_total_bytes];
        let mut used_count = 0u64;
        for c in used_in_new {
            if c >= 2 && c < new_limit && !bitmap_get(&bm_buf, c) {
                bitmap_set(&mut bm_buf, c, true);
                used_count += 1;
            }
        }
        for &c in &prepared.snap.bad_clusters {
            if c >= 2 && c < new_limit && !bitmap_get(&bm_buf, c) {
                bitmap_set(&mut bm_buf, c, true);
                used_count += 1;
            }
        }
        write_stream_slice(
            &mut io,
            boot.heap_bytes(),
            boot.cluster_bytes,
            &new_bm_clusters,
            0,
            &bm_buf,
        )?;
        io.sync()?;

        // 4. Update main + backup boot regions and checksums (sectors 11 and 23).
        let new_root = map_c(&prepared.remap, boot.root_cluster);
        let pct =
            ((u128::from(used_count) * 100) / u128::from(prepared.new_clusters)).min(100) as u8;
        write_boot_regions(
            &mut io,
            boot,
            prepared.new_volume_sectors,
            prepared.new_clusters,
            new_root,
            pct,
        )?;
        io.sync()?;
    } else {
        // Grow path: extend FAT, extend bitmap (allocating new cluster(s) if needed), update boot regions.
        let mut new_fat = prepared.snap.fat.clone();
        new_fat.resize(new_limit as usize, 0);

        let mut bm_clusters = prepared.snap.streams[prepared.snap.bitmap_stream_idx]
            .clusters
            .clone();
        if !prepared.grown_bitmap_clusters.is_empty() {
            bm_clusters.extend_from_slice(&prepared.grown_bitmap_clusters);
            write_fat_chain(&mut new_fat, &bm_clusters)?;
        }
        flush_fat(&mut io, boot, &new_fat)?;
        io.sync()?;

        // Rebuild Allocation Bitmap cleanly across all bm_clusters (new free bits are 0).
        let bm_total_bytes = bm_clusters.len() * boot.cluster_bytes as usize;
        let mut bm_buf = vec![0u8; bm_total_bytes];
        let mut used_count = 0u64;
        for s in &prepared.snap.streams {
            for &c in &s.clusters {
                if c >= 2 && c < new_limit && !bitmap_get(&bm_buf, c) {
                    bitmap_set(&mut bm_buf, c, true);
                    used_count += 1;
                }
            }
        }
        for &c in &prepared.grown_bitmap_clusters {
            if !bitmap_get(&bm_buf, c) {
                bitmap_set(&mut bm_buf, c, true);
                used_count += 1;
            }
        }
        for &c in &prepared.snap.bad_clusters {
            if c >= 2 && c < new_limit && !bitmap_get(&bm_buf, c) {
                bitmap_set(&mut bm_buf, c, true);
                used_count += 1;
            }
        }
        write_stream_slice(
            &mut io,
            boot.heap_bytes(),
            boot.cluster_bytes,
            &bm_clusters,
            0,
            &bm_buf,
        )?;

        // Update root directory Allocation Bitmap DataLength.
        if let EntryKind::Bitmap { entry_off } =
            prepared.snap.streams[prepared.snap.bitmap_stream_idx].kind
        {
            let root_clusters = &prepared.snap.dirs[0].clusters;
            let mut entry = read_stream_slice(
                &mut io,
                boot.heap_bytes(),
                boot.cluster_bytes,
                root_clusters,
                entry_off,
                DIR_ENTRY,
            )?;
            put_le64(&mut entry, EX_DATA_LENGTH, prepared.new_bm_bytes)?;
            write_stream_slice(
                &mut io,
                boot.heap_bytes(),
                boot.cluster_bytes,
                root_clusters,
                entry_off,
                &entry,
            )?;
        }
        io.sync()?;

        let pct =
            ((u128::from(used_count) * 100) / u128::from(prepared.new_clusters)).min(100) as u8;
        write_boot_regions(
            &mut io,
            boot,
            prepared.new_volume_sectors,
            prepared.new_clusters,
            boot.root_cluster,
            pct,
        )?;
        io.sync()?;
    }

    Ok(prepared.plan)
}
