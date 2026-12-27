//! Pure-Rust offline resizer for FAT16 and FAT32 volumes (grow and tail-relocating shrink).

use super::{
    SliceIo, format_name_bytes, format_utf16_name, le16, le32, put_le16, put_le32,
    read_stream_slice, types::ResizePlan, write_stream_slice,
};
use crate::{
    error::{Error, Result},
    fs_fat::layout::*,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    path::Path,
};

const FAT16_MIN_CLUSTERS: u64 = 4085;
const FAT16_MAX_CLUSTERS: u64 = 65_524;
const FAT32_MIN_CLUSTERS: u64 = 65_525;
const FAT32_MAX_CLUSTERS: u64 = 0x0fff_fff5;

const FSINFO_FREE_COUNT: usize = 488;
const FSINFO_NEXT_FREE: usize = 492;
const FSINFO_TRAIL: usize = 508;
const FSINFO_TRAIL_SIG: u32 = 0xaa55_0000;

const MAX_DIRS: usize = 262_144;
const MAX_DEPTH: usize = 128;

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
    fn min_clusters(self) -> u64 {
        match self {
            Self::Fat16 => FAT16_MIN_CLUSTERS,
            Self::Fat32 => FAT32_MIN_CLUSTERS,
        }
    }
    fn max_clusters(self) -> u64 {
        match self {
            Self::Fat16 => FAT16_MAX_CLUSTERS,
            Self::Fat32 => FAT32_MAX_CLUSTERS,
        }
    }
    fn is_free(self, raw: u32) -> bool {
        self.mask(raw) == 0
    }
    fn is_bad(self, raw: u32) -> bool {
        match self {
            Self::Fat16 => self.mask(raw) == FAT16_BAD,
            Self::Fat32 => self.mask(raw) == FAT32_BAD,
        }
    }
    fn is_eoc(self, raw: u32) -> bool {
        match self {
            Self::Fat16 => self.mask(raw) >= 0xfff8,
            Self::Fat32 => self.mask(raw) >= 0x0fff_fff8,
        }
    }
    fn mask(self, raw: u32) -> u32 {
        match self {
            Self::Fat16 => raw & 0xffff,
            Self::Fat32 => raw & FAT32_MASK,
        }
    }
}

#[derive(Clone)]
struct FatBpb {
    kind: FatKind,
    bps: u64,
    spc: u64,
    cluster_bytes: u64,
    reserved: u64,
    num_fats: u8,
    mirrored: bool,
    active_fat: u8,
    fat_sectors: u64,
    fat_bytes: u64,
    fat_offset: u64,
    root_offset: u64,
    root_bytes: u64,
    root_cluster: u32,
    first_data_sector: u64,
    heap_offset: u64,
    total_sectors: u64,
    clusters: u32,
    fat_capacity_clusters: u64,
    fs_info_sector: u16,
    backup_boot_sector: u16,
    boot_sector: Vec<u8>,
}

impl FatBpb {
    fn old_limit(&self) -> u32 {
        self.clusters.saturating_add(2)
    }

    fn cluster_offset(&self, cluster: u32) -> Result<u64> {
        if cluster < 2 || u64::from(cluster) >= u64::from(self.clusters) + 2 {
            return Err(Error::Invalid(format!(
                "cluster {cluster} out of range (2..{})",
                u64::from(self.clusters) + 2
            )));
        }
        u64::from(cluster - 2)
            .checked_mul(self.cluster_bytes)
            .and_then(|o| o.checked_add(self.heap_offset))
            .ok_or_else(|| Error::Invalid("cluster byte offset overflows".into()))
    }

    fn fat_copy_offset(&self, copy: u8) -> Result<u64> {
        u64::from(copy)
            .checked_mul(self.fat_bytes)
            .and_then(|o| o.checked_add(self.fat_offset))
            .ok_or_else(|| Error::Invalid("FAT copy offset overflows".into()))
    }

    fn active_fat_copies(&self) -> Vec<u8> {
        if self.mirrored {
            (0..self.num_fats).collect()
        } else {
            vec![self.active_fat]
        }
    }

    fn max_bytes(&self) -> u64 {
        let max_c = self.fat_capacity_clusters.min(self.kind.max_clusters());
        let max_sectors = self
            .first_data_sector
            .saturating_add(max_c.saturating_mul(self.spc))
            .min(u64::from(u32::MAX));
        max_sectors.saturating_mul(self.bps)
    }
}

#[derive(Clone)]
struct DirRecord {
    #[allow(dead_code)]
    id: usize,
    path: String,
    clusters: Vec<u32>, // empty for FAT16 fixed root
    parent_id: Option<usize>,
    dot_offset: Option<u64>,
    dotdot_offset: Option<u64>,
}

#[derive(Clone)]
struct EntryPatch {
    dir_id: usize,
    offset: u64,
    old_first: u32,
}

#[derive(Clone)]
struct LiveObj {
    path: String,
    is_dir: bool,
    dir_id: Option<usize>,
    entry_patch: Option<EntryPatch>,
    chain: Vec<u32>,
}

struct FatSnapshot {
    bpb: FatBpb,
    /// Raw FAT entries from the active copy (preserving reserved high 4 bits on FAT32).
    fat_raw: Vec<u32>,
    dirs: Vec<DirRecord>,
    objects: Vec<LiveObj>,
    warnings: Vec<String>,
    total_allocated: u64,
}

struct PreparedFat {
    plan: ResizePlan,
    snap: FatSnapshot,
    new_total_sectors: u64,
    new_clusters: u32,
    moves: Vec<(u32, u32)>,
    remap: HashMap<u32, u32>,
}

fn read_bpb(io: &mut SliceIo, current_len: u64) -> Result<FatBpb> {
    if current_len < 512 {
        return Err(Error::Invalid("volume smaller than 512 bytes".into()));
    }
    let head = io.read_vec(0, 512)?;
    if head.get(SIGNATURE..SIGNATURE + 2) != Some(&[0x55, 0xaa]) {
        return Err(Error::Invalid("missing FAT boot sector signature".into()));
    }
    if head.get(EXFAT_NAME..EXFAT_NAME + 8) == Some(b"EXFAT   ") {
        return Err(Error::Invalid(
            "volume is exFAT, not FAT16/FAT32; use exfat resizer".into(),
        ));
    }
    let jump = head.first().copied().unwrap_or(0);
    if !((jump == 0xeb && head.get(2).copied() == Some(0x90)) || jump == 0xe9) {
        return Err(Error::Invalid("invalid FAT boot jump instruction".into()));
    }
    let bps = u64::from(
        le16(&head, BYTES_PER_SECTOR).ok_or_else(|| Error::Invalid("truncated BPB".into()))?,
    );
    let spc = u64::from(
        head.get(SECTORS_PER_CLUSTER)
            .copied()
            .ok_or_else(|| Error::Invalid("truncated BPB".into()))?,
    );
    let reserved = u64::from(
        le16(&head, RESERVED_SECTORS).ok_or_else(|| Error::Invalid("truncated BPB".into()))?,
    );
    let num_fats = head
        .get(NUMBER_OF_FATS)
        .copied()
        .ok_or_else(|| Error::Invalid("truncated BPB".into()))?;
    let root_entries =
        u64::from(le16(&head, ROOT_ENTRIES).ok_or_else(|| Error::Invalid("truncated BPB".into()))?);
    let media = head
        .get(MEDIA)
        .copied()
        .ok_or_else(|| Error::Invalid("truncated BPB".into()))?;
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
        return Err(Error::Invalid("zero total sectors or FAT size".into()));
    }
    let volume_bytes = total_sectors
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("FAT volume size overflows".into()))?;
    if volume_bytes > current_len {
        return Err(Error::Invalid(format!(
            "FAT BPB claims {volume_bytes} bytes, exceeding partition slice length {current_len}"
        )));
    }
    let root_sectors = root_entries
        .checked_mul(DIR_ENTRY as u64)
        .map(|b| b.div_ceil(bps))
        .ok_or_else(|| Error::Invalid("root directory size overflows".into()))?;
    let first_data_sector = reserved
        .checked_add(
            u64::from(num_fats)
                .checked_mul(fat_sectors)
                .ok_or_else(|| Error::Invalid("FAT region size overflows".into()))?,
        )
        .and_then(|s| s.checked_add(root_sectors))
        .ok_or_else(|| Error::Invalid("first data sector overflows".into()))?;
    let data_sectors = total_sectors
        .checked_sub(first_data_sector)
        .ok_or_else(|| Error::Invalid("FAT data area smaller than headers".into()))?;
    let clusters_u64 = data_sectors / spc;
    let kind = if clusters_u64 < FAT16_MIN_CLUSTERS {
        return Err(Error::Invalid(
            "FAT12 resize is not supported; only FAT16 and FAT32 are supported".into(),
        ));
    } else if clusters_u64 <= FAT16_MAX_CLUSTERS {
        FatKind::Fat16
    } else {
        FatKind::Fat32
    };
    let fat_size_16 = le16(&head, FAT_SIZE_16).unwrap_or(0);
    if (kind == FatKind::Fat32) != (root_entries == 0 && fat_size_16 == 0) {
        return Err(Error::Invalid(
            "FAT BPB root/FAT16 fields inconsistent with cluster count".into(),
        ));
    }
    let fat_bytes = fat_sectors
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("FAT bytes overflow".into()))?;
    let fat_entries_total = fat_bytes / kind.entry_bytes();
    if fat_entries_total < clusters_u64 + 2 {
        return Err(Error::Invalid(
            "FAT table is smaller than cluster count requires".into(),
        ));
    }
    let clusters = u32::try_from(clusters_u64)
        .map_err(|_| Error::Invalid("FAT cluster count overflow".into()))?;
    let (mirrored, active_fat, root_cluster, fs_info_sector, backup_boot_sector) =
        if kind == FatKind::Fat32 {
            let ext_flags = le16(&head, EXT_FLAGS).unwrap_or(0);
            let mirrored = (ext_flags & 0x80) == 0;
            let active = if mirrored {
                0
            } else {
                (ext_flags & 0x0f) as u8
            };
            if active >= num_fats {
                return Err(Error::Invalid("FAT32 active FAT index out of range".into()));
            }
            let root = le32(&head, ROOT_CLUSTER).unwrap_or(0);
            if root < 2 || u64::from(root) >= clusters_u64 + 2 {
                return Err(Error::Invalid(format!(
                    "FAT32 root cluster {root} out of range"
                )));
            }
            (
                mirrored,
                active,
                root,
                le16(&head, FS_INFO).unwrap_or(0),
                le16(&head, BACKUP_BOOT).unwrap_or(0),
            )
        } else {
            (true, 0, 0, 0, 0)
        };
    let boot_sector = if bps == 512 {
        head
    } else {
        io.read_vec(
            0,
            usize::try_from(bps).map_err(|_| Error::Invalid("sector size".into()))?,
        )?
    };
    let fat_offset = reserved
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("FAT offset overflows".into()))?;
    let root_offset = reserved
        .checked_add(u64::from(num_fats) * fat_sectors)
        .and_then(|s| s.checked_mul(bps))
        .ok_or_else(|| Error::Invalid("root offset overflows".into()))?;
    let heap_offset = first_data_sector
        .checked_mul(bps)
        .ok_or_else(|| Error::Invalid("heap offset overflows".into()))?;
    Ok(FatBpb {
        kind,
        bps,
        spc,
        cluster_bytes: bps.saturating_mul(spc),
        reserved,
        num_fats,
        mirrored,
        active_fat,
        fat_sectors,
        fat_bytes,
        fat_offset,
        root_offset,
        root_bytes: root_entries * DIR_ENTRY as u64,
        root_cluster,
        first_data_sector,
        heap_offset,
        total_sectors,
        clusters,
        fat_capacity_clusters: fat_entries_total.saturating_sub(2),
        fs_info_sector,
        backup_boot_sector,
        boot_sector,
    })
}

fn read_raw_fat(io: &mut SliceIo, bpb: &FatBpb, copy: u8) -> Result<Vec<u32>> {
    let entries = bpb.old_limit() as usize;
    let entry_bytes = bpb.kind.entry_bytes() as usize;
    let byte_len = entries
        .checked_mul(entry_bytes)
        .ok_or_else(|| Error::Invalid("FAT read size overflows".into()))?;
    let off = bpb.fat_copy_offset(copy)?;
    let bytes = io.read_vec(off, byte_len)?;
    let mut out = Vec::with_capacity(entries);
    for i in 0..entries {
        let v = match bpb.kind {
            FatKind::Fat16 => u32::from(
                le16(&bytes, i * 2)
                    .ok_or_else(|| Error::Invalid("FAT16 entry truncated".into()))?,
            ),
            FatKind::Fat32 => {
                le32(&bytes, i * 4).ok_or_else(|| Error::Invalid("FAT32 entry truncated".into()))?
            }
        };
        out.push(v);
    }
    Ok(out)
}

fn check_clean_fat1(kind: FatKind, fat1: u32) -> Result<()> {
    let (clean, no_err) = match kind {
        FatKind::Fat16 => (fat1 & 0x8000 != 0, fat1 & 0x4000 != 0),
        FatKind::Fat32 => (fat1 & 0x0800_0000 != 0, fat1 & 0x0400_0000 != 0),
    };
    if !clean || !no_err {
        return Err(Error::Invalid(format!(
            "DIRTY_FILESYSTEM: {} volume is not clean (clean_shutdown={clean}, no_hard_error={no_err}); run fsck before resizing",
            kind.name()
        )));
    }
    Ok(())
}

fn follow_chain(bpb: &FatBpb, fat_raw: &[u32], first: u32) -> Result<Vec<u32>> {
    let limit = bpb.old_limit();
    if first < 2 || first >= limit {
        return Err(Error::Invalid(format!(
            "cluster chain starts out of range: {first}"
        )));
    }
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = first;
    loop {
        if !seen.insert(cur) {
            return Err(Error::Invalid(format!(
                "cluster chain cycle detected at cluster {cur}"
            )));
        }
        chain.push(cur);
        if chain.len() as u64 > u64::from(bpb.clusters) {
            return Err(Error::Invalid("cluster chain exceeds volume size".into()));
        }
        let raw = fat_raw
            .get(cur as usize)
            .copied()
            .ok_or_else(|| Error::Invalid(format!("FAT entry {cur} out of range")))?;
        if bpb.kind.is_eoc(raw) {
            return Ok(chain);
        }
        if bpb.kind.is_free(raw) {
            return Err(Error::Invalid(format!(
                "cluster chain cut at free entry {cur}"
            )));
        }
        if bpb.kind.is_bad(raw) {
            return Err(Error::Invalid(format!(
                "cluster chain passes through bad cluster {cur}"
            )));
        }
        let next = bpb.kind.mask(raw);
        if next < 2 || next >= limit {
            return Err(Error::Invalid(format!(
                "cluster chain next pointer {next} out of range (from {cur})"
            )));
        }
        cur = next;
    }
}

fn short_name_display(raw: &[u8; 11]) -> String {
    fn trim(s: &[u8]) -> &[u8] {
        let end = s.iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1);
        s.get(..end).unwrap_or_default()
    }
    let base_slice = raw.get(..8).unwrap_or_default();
    let ext_slice = raw.get(8..).unwrap_or_default();
    let mut name = trim(base_slice).to_vec();
    let ext = trim(ext_slice);
    if !ext.is_empty() {
        name.push(b'.');
        name.extend_from_slice(ext);
    }
    if name.first().copied() == Some(DIR_KANJI_E5) {
        name[0] = DIR_DELETED;
    }
    format_name_bytes(&name)
}

fn short_checksum(name: &[u8; 11]) -> u8 {
    name.iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

fn decode_lfn(parts: &[(u8, u8, [u16; 13])], short_raw: &[u8; 11]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let chk = short_checksum(short_raw);
    let n = parts.len();
    for (i, &(order, c, _)) in parts.iter().enumerate() {
        let want = (n - i) as u8 | if i == 0 { LFN_LAST } else { 0 };
        if order != want || c != chk {
            return None;
        }
    }
    let mut units = Vec::new();
    let mut ended = false;
    for &(_, _, chars) in parts.iter().rev() {
        for u in chars {
            if ended {
                if u != 0xffff && u != 0 {
                    return None;
                }
            } else if u == 0 {
                ended = true;
            } else {
                units.push(u);
            }
        }
    }
    (!units.is_empty() && units.len() <= 255).then(|| format_utf16_name(&units))
}

fn read_lfn_units(e: &[u8]) -> Option<[u16; 13]> {
    let mut units = [0u16; 13];
    let spots = (0..5)
        .map(|i| LFN_NAME1 + 2 * i)
        .chain((0..6).map(|i| LFN_NAME2 + 2 * i))
        .chain((0..2).map(|i| LFN_NAME3 + 2 * i));
    for (slot, at) in units.iter_mut().zip(spots) {
        *slot = le16(e, at)?;
    }
    Some(units)
}

fn entry_first_cluster(kind: FatKind, e: &[u8]) -> u32 {
    let lo = u32::from(le16(e, DIR_CLUSTER_LO).unwrap_or(0));
    if kind == FatKind::Fat32 {
        let hi = u32::from(le16(e, DIR_CLUSTER_HI).unwrap_or(0));
        (hi << 16) | lo
    } else {
        lo
    }
}

fn snapshot_fat(io: &mut SliceIo, current_len: u64) -> Result<FatSnapshot> {
    let bpb = read_bpb(io, current_len)?;
    let mut warnings = Vec::new();

    if bpb.kind == FatKind::Fat32
        && bpb.backup_boot_sector != 0
        && bpb.backup_boot_sector != 0xffff
        && u64::from(bpb.backup_boot_sector) < bpb.reserved
    {
        let off = u64::from(bpb.backup_boot_sector).saturating_mul(bpb.bps);
        let backup = io.read_vec(off, bpb.bps as usize)?;
        if backup.get(..90) != bpb.boot_sector.get(..90) {
            warnings.push(format!(
                "FAT_BOOT_COPIES_DIFFER: backup boot sector {} differed from primary; it will be resynchronized on apply",
                bpb.backup_boot_sector
            ));
        }
    }

    let fat_raw = read_raw_fat(io, &bpb, bpb.active_fat)?;
    let fat1 = fat_raw
        .get(1)
        .copied()
        .ok_or_else(|| Error::Invalid("FAT missing entry 1".into()))?;
    check_clean_fat1(bpb.kind, fat1)?;

    if bpb.mirrored {
        for copy in 0..bpb.num_fats {
            if copy == bpb.active_fat {
                continue;
            }
            let other = read_raw_fat(io, &bpb, copy)?;
            let other_fat1 = other.get(1).copied().unwrap_or(0);
            check_clean_fat1(bpb.kind, other_fat1)?;
            for (idx, (&a, &b)) in fat_raw.iter().zip(other.iter()).enumerate().skip(2) {
                if bpb.kind.mask(a) != bpb.kind.mask(b) {
                    return Err(Error::Invalid(format!(
                        "FAT_COPIES_DIFFER: FAT{} and FAT{} disagree at cluster {idx}; run fsck before resizing",
                        bpb.active_fat, copy
                    )));
                }
            }
        }
    } else if bpb.num_fats > 1 {
        warnings.push(format!(
            "FAT32 mirroring is disabled; only active FAT{} will be updated",
            bpb.active_fat
        ));
    }

    let old_limit = bpb.old_limit() as usize;
    let mut claimed = vec![false; old_limit];
    let mut dirs: Vec<DirRecord> = Vec::new();
    let mut objects: Vec<LiveObj> = Vec::new();
    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();

    let root_clusters = if bpb.kind == FatKind::Fat32 {
        let chain = follow_chain(&bpb, &fat_raw, bpb.root_cluster)?;
        for &c in &chain {
            claim_cluster(&mut claimed, c, "/")?;
        }
        visited_dirs.insert(bpb.root_cluster);
        objects.push(LiveObj {
            path: "/".into(),
            is_dir: true,
            dir_id: Some(0),
            entry_patch: None,
            chain: chain.clone(),
        });
        chain
    } else {
        Vec::new()
    };

    dirs.push(DirRecord {
        id: 0,
        path: "/".into(),
        clusters: root_clusters,
        parent_id: None,
        dot_offset: None,
        dotdot_offset: None,
    });
    queue.push_back((0, 0));

    while let Some((dir_id, depth)) = queue.pop_front() {
        if dirs.len() > MAX_DIRS {
            return Err(Error::Invalid(
                "directory count exceeds safety bound".into(),
            ));
        }
        if depth > MAX_DEPTH {
            return Err(Error::Invalid(
                "directory nesting exceeds safety bound".into(),
            ));
        }
        let dir_rec = dirs[dir_id].clone();
        let buf = if dir_rec.clusters.is_empty() {
            io.read_vec(
                bpb.root_offset,
                usize::try_from(bpb.root_bytes)
                    .map_err(|_| Error::Invalid("root directory too large".into()))?,
            )?
        } else {
            let total = dir_rec
                .clusters
                .len()
                .checked_mul(bpb.cluster_bytes as usize)
                .ok_or_else(|| Error::Invalid("directory buffer size overflows".into()))?;
            read_stream_slice(
                io,
                bpb.heap_offset,
                bpb.cluster_bytes,
                &dir_rec.clusters,
                0,
                total,
            )?
        };

        let mut longs: Vec<(u8, u8, [u16; 13])> = Vec::new();
        for (idx, chunk) in buf.as_chunks::<DIR_ENTRY>().0.iter().enumerate() {
            let stream_off = (idx * DIR_ENTRY) as u64;
            let first_byte = chunk.first().copied().unwrap_or(0);
            if first_byte == 0 {
                break;
            }
            let attr = chunk.get(DIR_ATTR).copied().unwrap_or(0);
            if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
                if first_byte != DIR_DELETED
                    && chunk.get(LFN_TYPE).copied() == Some(0)
                    && le16(chunk, LFN_CLUSTER) == Some(0)
                    && let Some(units) = read_lfn_units(chunk)
                {
                    longs.push((
                        first_byte,
                        chunk.get(LFN_CHECKSUM).copied().unwrap_or(0),
                        units,
                    ));
                } else {
                    longs.clear();
                }
                continue;
            }
            let parts = std::mem::take(&mut longs);
            if first_byte == DIR_DELETED {
                continue;
            }
            let Some(raw_name) = chunk.get(..11).and_then(|s| <[u8; 11]>::try_from(s).ok()) else {
                continue;
            };
            if attr & ATTR_VOLUME_ID != 0 {
                continue;
            }
            if raw_name == *b".          " {
                dirs[dir_id].dot_offset = Some(stream_off);
                continue;
            }
            if raw_name == *b"..         " {
                dirs[dir_id].dotdot_offset = Some(stream_off);
                continue;
            }
            let name =
                decode_lfn(&parts, &raw_name).unwrap_or_else(|| short_name_display(&raw_name));
            let path = if dir_rec.path == "/" {
                format!("/{name}")
            } else {
                format!("{}/{name}", dir_rec.path)
            };
            let is_dir = attr & ATTR_DIRECTORY != 0;
            let first_cluster = entry_first_cluster(bpb.kind, chunk);
            let chain = if first_cluster == 0 {
                Vec::new()
            } else {
                let c = follow_chain(&bpb, &fat_raw, first_cluster)?;
                for &cl in &c {
                    claim_cluster(&mut claimed, cl, &path)?;
                }
                c
            };
            let child_dir_id = if is_dir && first_cluster != 0 {
                if !visited_dirs.insert(first_cluster) {
                    return Err(Error::Invalid(format!(
                        "CROSS_LINKED: directory {path} shares starting cluster {first_cluster}"
                    )));
                }
                let id = dirs.len();
                dirs.push(DirRecord {
                    id,
                    path: path.clone(),
                    clusters: chain.clone(),
                    parent_id: Some(dir_id),
                    dot_offset: None,
                    dotdot_offset: None,
                });
                queue.push_back((id, depth + 1));
                Some(id)
            } else {
                None
            };
            objects.push(LiveObj {
                path,
                is_dir,
                dir_id: child_dir_id,
                entry_patch: if first_cluster != 0 {
                    Some(EntryPatch {
                        dir_id,
                        offset: stream_off,
                        old_first: first_cluster,
                    })
                } else {
                    None
                },
                chain,
            });
        }
    }

    let mut total_allocated = 0u64;
    for (idx, &raw) in fat_raw.iter().enumerate().skip(2) {
        if bpb.kind.is_free(raw) || bpb.kind.is_bad(raw) {
            continue;
        }
        if !claimed.get(idx).copied().unwrap_or(false) {
            return Err(Error::Invalid(format!(
                "ORPHAN_CLUSTERS: allocated cluster {idx} is not referenced by any live file or directory; run fsck before resizing"
            )));
        }
        total_allocated += 1;
    }

    Ok(FatSnapshot {
        bpb,
        fat_raw,
        dirs,
        objects,
        warnings,
        total_allocated,
    })
}

fn claim_cluster(claimed: &mut [bool], cluster: u32, path: &str) -> Result<()> {
    let slot = claimed
        .get_mut(cluster as usize)
        .ok_or_else(|| Error::Invalid(format!("cluster {cluster} out of bounds for {path}")))?;
    if *slot {
        return Err(Error::Invalid(format!(
            "CROSS_LINKED: cluster {cluster} is claimed by multiple live entries (detected at {path})"
        )));
    }
    *slot = true;
    Ok(())
}

/// Compute the minimum cluster count needed to store `total_allocated` live clusters while
/// respecting bad clusters and the FAT type's minimum cluster threshold.
fn compute_min_clusters(bpb: &FatBpb, fat_raw: &[u32], total_allocated: u64) -> u64 {
    let mut usable = 0u64;
    let mut end_cluster = 2u64;
    for (idx, &raw) in fat_raw.iter().enumerate().skip(2) {
        if usable >= total_allocated {
            break;
        }
        end_cluster = idx as u64 + 1;
        if !bpb.kind.is_bad(raw) {
            usable += 1;
        }
    }
    if usable < total_allocated {
        end_cluster = end_cluster.saturating_add(total_allocated - usable);
    }
    end_cluster.saturating_sub(2).max(bpb.kind.min_clusters())
}

fn prepare_fat(io: &mut SliceIo, current_len: u64, target_len: u64) -> Result<PreparedFat> {
    let mut snap = snapshot_fat(io, current_len)?;
    let bpb = &snap.bpb;
    let min_clusters = compute_min_clusters(bpb, &snap.fat_raw, snap.total_allocated);
    let min_bytes = bpb
        .first_data_sector
        .saturating_add(min_clusters.saturating_mul(bpb.spc))
        .saturating_mul(bpb.bps);
    let max_bytes = bpb.max_bytes();

    if target_len < bpb.first_data_sector.saturating_mul(bpb.bps) {
        return Err(Error::Invalid(format!(
            "FAT_TYPE_BOUNDARY: target {target_len} bytes is smaller than {} headers (min_bytes={min_bytes})",
            bpb.kind.name()
        )));
    }
    let new_total_sectors = target_len / bpb.bps;
    let old_total_sectors = bpb.total_sectors;
    let new_data_sectors = new_total_sectors
        .checked_sub(bpb.first_data_sector)
        .ok_or_else(|| {
            Error::Invalid(format!(
                "FAT_TYPE_BOUNDARY: target {target_len} bytes is smaller than {} headers (min_bytes={min_bytes})",
                bpb.kind.name()
            ))
        })?;
    let new_clusters_u64 = new_data_sectors / bpb.spc;

    if new_clusters_u64 < bpb.kind.min_clusters() {
        return Err(Error::Invalid(format!(
            "FAT_TYPE_BOUNDARY: cannot shrink {} to {new_clusters_u64} clusters (minimum for {} is {}, min_bytes={min_bytes})",
            bpb.kind.name(),
            bpb.kind.name(),
            bpb.kind.min_clusters()
        )));
    }
    if new_total_sectors > u64::from(u32::MAX) {
        return Err(Error::Invalid(format!(
            "FAT_TABLE_LIMIT: target sector count {new_total_sectors} exceeds 32-bit TotalSectors limit (max_bytes={max_bytes})"
        )));
    }
    if new_clusters_u64 > bpb.kind.max_clusters() {
        return Err(Error::Invalid(format!(
            "FAT_TYPE_BOUNDARY: cannot grow {} to {new_clusters_u64} clusters (maximum for {} is {}, max_bytes={max_bytes})",
            bpb.kind.name(),
            bpb.kind.name(),
            bpb.kind.max_clusters()
        )));
    }
    if new_clusters_u64 > bpb.fat_capacity_clusters {
        return Err(Error::Invalid(format!(
            "FAT_TABLE_LIMIT: existing {} FAT ({} sectors) holds at most {} clusters (max_bytes={max_bytes}), cannot grow to {new_clusters_u64} clusters without shifting data",
            bpb.kind.name(),
            bpb.fat_sectors,
            bpb.fat_capacity_clusters
        )));
    }
    let new_clusters = u32::try_from(new_clusters_u64)
        .map_err(|_| Error::Invalid("target cluster count overflows u32".into()))?;
    let new_limit = new_clusters.saturating_add(2);

    if new_total_sectors == old_total_sectors {
        let plan = ResizePlan {
            filesystem: bpb.kind.name(),
            direction: "noop",
            current_bytes: current_len,
            target_bytes: new_total_sectors * bpb.bps,
            min_bytes,
            max_bytes: Some(max_bytes),
            unit_bytes: bpb.cluster_bytes,
            relocated_units: 0,
            relocated_inodes: 0,
            affected_files: Vec::new(),
            warnings: snap.warnings.clone(),
        };
        return Ok(PreparedFat {
            plan,
            snap,
            new_total_sectors,
            new_clusters,
            moves: Vec::new(),
            remap: HashMap::new(),
        });
    }

    if new_total_sectors > old_total_sectors {
        let plan = ResizePlan {
            filesystem: bpb.kind.name(),
            direction: "grow",
            current_bytes: current_len,
            target_bytes: new_total_sectors * bpb.bps,
            min_bytes,
            max_bytes: Some(max_bytes),
            unit_bytes: bpb.cluster_bytes,
            relocated_units: 0,
            relocated_inodes: 0,
            affected_files: Vec::new(),
            warnings: snap.warnings.clone(),
        };
        return Ok(PreparedFat {
            plan,
            snap,
            new_total_sectors,
            new_clusters,
            moves: Vec::new(),
            remap: HashMap::new(),
        });
    }

    // Shrink path: relocate every live cluster >= new_limit into free clusters in 2..new_limit.
    let mut free_head: Vec<u32> = Vec::new();
    let mut tail_alloc: Vec<u32> = Vec::new();
    let mut tail_bad = 0u64;
    for (idx, &raw) in snap.fat_raw.iter().enumerate().skip(2) {
        let c = idx as u32;
        if c < new_limit {
            if bpb.kind.is_free(raw) {
                free_head.push(c);
            }
        } else if bpb.kind.is_bad(raw) {
            tail_bad += 1;
        } else if !bpb.kind.is_free(raw) {
            tail_alloc.push(c);
        }
    }
    if tail_bad > 0 {
        snap.warnings.push(format!(
            "{tail_bad} bad cluster(s) beyond new end were dropped during shrink"
        ));
    }
    if tail_alloc.len() > free_head.len() {
        return Err(Error::Invalid(format!(
            "INSUFFICIENT_SPACE: need {} free head clusters to relocate {} tail clusters, only {} available (min_bytes={min_bytes})",
            tail_alloc.len(),
            tail_alloc.len(),
            free_head.len()
        )));
    }
    let mut moves = Vec::with_capacity(tail_alloc.len());
    let mut remap = HashMap::with_capacity(tail_alloc.len());
    for (&old_c, &new_c) in tail_alloc.iter().zip(free_head.iter()) {
        moves.push((old_c, new_c));
        remap.insert(old_c, new_c);
    }
    let mut affected = BTreeSet::new();
    for obj in &snap.objects {
        if obj.chain.iter().any(|c| remap.contains_key(c)) {
            affected.insert(obj.path.clone());
        }
    }
    let affected_files: Vec<String> = affected.into_iter().collect();
    let plan = ResizePlan {
        filesystem: bpb.kind.name(),
        direction: "shrink",
        current_bytes: current_len,
        target_bytes: new_total_sectors * bpb.bps,
        min_bytes,
        max_bytes: Some(max_bytes),
        unit_bytes: bpb.cluster_bytes,
        relocated_units: moves.len() as u64,
        relocated_inodes: affected_files.len() as u64,
        affected_files,
        warnings: snap.warnings.clone(),
    };
    Ok(PreparedFat {
        plan,
        snap,
        new_total_sectors,
        new_clusters,
        moves,
        remap,
    })
}

fn map_cluster(remap: &HashMap<u32, u32>, c: u32) -> u32 {
    remap.get(&c).copied().unwrap_or(c)
}

fn patch_dir_entry_cluster(
    io: &mut SliceIo,
    bpb: &FatBpb,
    dir: &DirRecord,
    remap: &HashMap<u32, u32>,
    stream_off: u64,
    new_first: u32,
) -> Result<()> {
    let mut entry = if dir.clusters.is_empty() {
        io.read_vec(bpb.root_offset + stream_off, DIR_ENTRY)?
    } else {
        let mapped: Vec<u32> = dir
            .clusters
            .iter()
            .map(|&c| map_cluster(remap, c))
            .collect();
        read_stream_slice(
            io,
            bpb.heap_offset,
            bpb.cluster_bytes,
            &mapped,
            stream_off,
            DIR_ENTRY,
        )?
    };
    if bpb.kind == FatKind::Fat32 {
        put_le16(&mut entry, DIR_CLUSTER_HI, (new_first >> 16) as u16)?;
    }
    put_le16(&mut entry, DIR_CLUSTER_LO, (new_first & 0xffff) as u16)?;
    if dir.clusters.is_empty() {
        io.write_at(bpb.root_offset + stream_off, &entry)?;
    } else {
        let mapped: Vec<u32> = dir
            .clusters
            .iter()
            .map(|&c| map_cluster(remap, c))
            .collect();
        write_stream_slice(
            io,
            bpb.heap_offset,
            bpb.cluster_bytes,
            &mapped,
            stream_off,
            &entry,
        )?;
    }
    Ok(())
}

fn write_fat_entries(
    io: &mut SliceIo,
    bpb: &FatBpb,
    fat_raw: &[u32],
    start_entry: usize,
) -> Result<()> {
    let entry_bytes = bpb.kind.entry_bytes() as usize;
    let slice = fat_raw
        .get(start_entry..)
        .ok_or_else(|| Error::Invalid("FAT start entry out of bounds".into()))?;
    let mut buf = Vec::with_capacity(slice.len() * entry_bytes);
    for &v in slice {
        match bpb.kind {
            FatKind::Fat16 => buf.extend_from_slice(&(v as u16).to_le_bytes()),
            FatKind::Fat32 => buf.extend_from_slice(&v.to_le_bytes()),
        }
    }
    let rel_start = (start_entry * entry_bytes) as u64;
    for copy in bpb.active_fat_copies() {
        let off = bpb.fat_copy_offset(copy)? + rel_start;
        io.write_at(off, &buf)?;
    }
    Ok(())
}

fn update_fsinfo(
    io: &mut SliceIo,
    bpb: &FatBpb,
    fat_raw: &[u32],
    new_clusters: u32,
    warnings: &mut Vec<String>,
) -> Result<()> {
    if bpb.kind != FatKind::Fat32 {
        return Ok(());
    }
    let sector = bpb.fs_info_sector;
    if sector == 0 || sector == 0xffff || u64::from(sector) >= bpb.reserved {
        return Ok(());
    }
    let new_limit = new_clusters.saturating_add(2) as usize;
    let mut free_count = 0u32;
    let mut next_free = 0xffff_ffffu32;
    for (idx, &raw) in fat_raw.iter().enumerate().take(new_limit).skip(2) {
        if bpb.kind.is_free(raw) {
            free_count = free_count.saturating_add(1);
            if next_free == 0xffff_ffff {
                next_free = idx as u32;
            }
        }
    }
    let mut locations = vec![u64::from(sector)];
    if bpb.backup_boot_sector != 0 && bpb.backup_boot_sector != 0xffff {
        let backup_fsinfo = u64::from(bpb.backup_boot_sector).saturating_add(u64::from(sector));
        if backup_fsinfo < bpb.reserved {
            locations.push(backup_fsinfo);
        }
    }
    for (i, sec) in locations.into_iter().enumerate() {
        let off = sec.saturating_mul(bpb.bps);
        let mut buf = io.read_vec(off, bpb.bps as usize)?;
        let sig_ok = le32(&buf, FSINFO_LEAD) == Some(FSINFO_LEAD_SIG)
            && le32(&buf, FSINFO_STRUCT) == Some(FSINFO_STRUCT_SIG)
            && le32(&buf, FSINFO_TRAIL) == Some(FSINFO_TRAIL_SIG);
        if !sig_ok {
            if i == 0 {
                warnings
                    .push("FSInfo sector lacked valid signatures and was left unchanged".into());
            }
            continue;
        }
        put_le32(&mut buf, FSINFO_FREE_COUNT, free_count)?;
        put_le32(&mut buf, FSINFO_NEXT_FREE, next_free)?;
        io.write_at(off, &buf)?;
    }
    Ok(())
}

fn update_boot_sectors(
    io: &mut SliceIo,
    bpb: &FatBpb,
    new_total_sectors: u64,
    new_root_cluster: u32,
) -> Result<()> {
    let mut boot = bpb.boot_sector.clone();
    if bpb.kind == FatKind::Fat32 {
        put_le16(&mut boot, TOTAL_SECTORS_16, 0)?;
        put_le32(&mut boot, TOTAL_SECTORS_32, new_total_sectors as u32)?;
        put_le32(&mut boot, ROOT_CLUSTER, new_root_cluster)?;
    } else if new_total_sectors < 0x1_0000 {
        put_le16(&mut boot, TOTAL_SECTORS_16, new_total_sectors as u16)?;
        put_le32(&mut boot, TOTAL_SECTORS_32, 0)?;
    } else {
        put_le16(&mut boot, TOTAL_SECTORS_16, 0)?;
        put_le32(&mut boot, TOTAL_SECTORS_32, new_total_sectors as u32)?;
    }
    io.write_at(0, &boot)?;
    if bpb.kind == FatKind::Fat32
        && bpb.backup_boot_sector != 0
        && bpb.backup_boot_sector != 0xffff
        && u64::from(bpb.backup_boot_sector) < bpb.reserved
    {
        let off = u64::from(bpb.backup_boot_sector).saturating_mul(bpb.bps);
        io.write_at(off, &boot)?;
    }
    Ok(())
}

/// Inspect a FAT16 or FAT32 volume inside `[offset, offset + current_len)` and compute a
/// read-only resize plan for `target_len`. Never writes to `path`.
///
/// Errors if the volume is unreadable, not FAT16/FAT32, dirty (`DIRTY_FILESYSTEM`),
/// cross-linked, has orphan clusters, disagrees between mirrored FAT copies, crosses a FAT
/// type boundary (`FAT_TYPE_BOUNDARY`), exceeds existing FAT capacity (`FAT_TABLE_LIMIT`),
/// or lacks free head space for shrink (`INSUFFICIENT_SPACE`).
pub(crate) fn plan_fat(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let mut io = SliceIo::open_ro(path, offset, current_len)?;
    Ok(prepare_fat(&mut io, current_len, target_len)?.plan)
}

/// Validate and apply an offline FAT16 or FAT32 resize over `[offset, offset + current_len)`.
///
/// Validates strictly read-only first so refused operations and no-ops write 0 bytes.
/// For grows, the backing file must already cover `[offset, offset + target_len)`.
pub(crate) fn apply_fat(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let mut prepared = {
        let mut ro = SliceIo::open_ro(path, offset, current_len)?;
        prepare_fat(&mut ro, current_len, target_len)?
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
    let bpb = &prepared.snap.bpb;

    if prepared.plan.direction == "shrink" {
        // 1. Copy every relocated tail cluster payload to its free head destination.
        let mut buf = vec![0u8; bpb.cluster_bytes as usize];
        for &(old_c, new_c) in &prepared.moves {
            let src = bpb.cluster_offset(old_c)?;
            let dst = bpb.cluster_offset(new_c)?;
            io.read_at(src, &mut buf)?;
            io.write_at(dst, &buf)?;
        }
        io.sync()?;

        // 2. Patch directory entries (plus . and .. in subdirectories) at post-remap locations.
        for obj in &prepared.snap.objects {
            if let Some(patch) = &obj.entry_patch {
                let new_first = map_cluster(&prepared.remap, patch.old_first);
                if new_first != patch.old_first {
                    let parent_dir = &prepared.snap.dirs[patch.dir_id];
                    patch_dir_entry_cluster(
                        &mut io,
                        bpb,
                        parent_dir,
                        &prepared.remap,
                        patch.offset,
                        new_first,
                    )?;
                }
            }
            if obj.is_dir
                && let Some(dir_id) = obj.dir_id
                && dir_id != 0
            {
                let dir = &prepared.snap.dirs[dir_id];
                let old_self = dir.clusters.first().copied().unwrap_or(0);
                let new_self = map_cluster(&prepared.remap, old_self);
                if new_self != old_self
                    && let Some(dot_off) = dir.dot_offset
                {
                    patch_dir_entry_cluster(&mut io, bpb, dir, &prepared.remap, dot_off, new_self)?;
                }
                if let Some(parent_id) = dir.parent_id
                    && parent_id != 0
                {
                    let parent = &prepared.snap.dirs[parent_id];
                    let old_parent = parent.clusters.first().copied().unwrap_or(0);
                    let new_parent = map_cluster(&prepared.remap, old_parent);
                    if new_parent != old_parent
                        && let Some(dotdot_off) = dir.dotdot_offset
                    {
                        patch_dir_entry_cluster(
                            &mut io,
                            bpb,
                            dir,
                            &prepared.remap,
                            dotdot_off,
                            new_parent,
                        )?;
                    }
                }
            }
        }
        io.sync()?;

        // 3. Rewrite all active FAT copies and clear freed tail entries.
        let mut new_fat = prepared.snap.fat_raw.clone();
        let new_limit = prepared.new_clusters.saturating_add(2) as usize;
        for &(old_c, new_c) in &prepared.moves {
            let old_raw = prepared.snap.fat_raw[old_c as usize];
            let new_val = if bpb.kind.is_eoc(old_raw) {
                bpb.kind.mask(old_raw)
            } else {
                map_cluster(&prepared.remap, bpb.kind.mask(old_raw))
            };
            let hi = if bpb.kind == FatKind::Fat32 {
                new_fat[new_c as usize] & !FAT32_MASK
            } else {
                0
            };
            new_fat[new_c as usize] = hi | new_val;
        }
        for idx in 2..new_limit {
            let raw = prepared.snap.fat_raw[idx];
            if bpb.kind.is_free(raw) || bpb.kind.is_bad(raw) || bpb.kind.is_eoc(raw) {
                continue;
            }
            let old_next = bpb.kind.mask(raw);
            let new_next = map_cluster(&prepared.remap, old_next);
            if new_next != old_next {
                let hi = if bpb.kind == FatKind::Fat32 {
                    new_fat[idx] & !FAT32_MASK
                } else {
                    0
                };
                new_fat[idx] = hi | new_next;
            }
        }
        for slot in new_fat.iter_mut().skip(new_limit) {
            *slot = 0;
        }
        write_fat_entries(&mut io, bpb, &new_fat, 0)?;
        io.sync()?;

        // 4. Update FSInfo, primary boot sector, and FAT32 backup boot sector.
        let new_root = if bpb.kind == FatKind::Fat32 {
            map_cluster(&prepared.remap, bpb.root_cluster)
        } else {
            0
        };
        update_fsinfo(
            &mut io,
            bpb,
            &new_fat,
            prepared.new_clusters,
            &mut prepared.plan.warnings,
        )?;
        update_boot_sectors(&mut io, bpb, prepared.new_total_sectors, new_root)?;
        io.sync()?;
    } else {
        // Grow path: extend clean FAT entries, FSInfo, and boot sector(s).
        let old_limit = bpb.old_limit() as usize;
        let new_limit = prepared.new_clusters.saturating_add(2) as usize;
        let mut new_fat = prepared.snap.fat_raw.clone();
        new_fat.resize(new_limit, 0);
        if new_limit > old_limit {
            write_fat_entries(&mut io, bpb, &new_fat, old_limit)?;
            io.sync()?;
        }
        update_fsinfo(
            &mut io,
            bpb,
            &new_fat,
            prepared.new_clusters,
            &mut prepared.plan.warnings,
        )?;
        update_boot_sectors(&mut io, bpb, prepared.new_total_sectors, bpb.root_cluster)?;
        io.sync()?;
    }

    Ok(prepared.plan)
}
