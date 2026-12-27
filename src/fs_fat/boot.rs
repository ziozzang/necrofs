//! Boot sector of FAT12/16/32 (fatgen103 sections 3 and 4) and boot region of exFAT
//! (exFAT specification sections 3.1 to 3.4).
use super::{Kind, Media, byte, invalid, layout::*, le16, le32, le64};
use crate::error::Result;

/// More clusters than this are refused: the merged FAT alone would need 256 MiB.
pub(crate) const MAX_CLUSTERS: u32 = 1 << 26;

/// Where the volume keeps its tables and files, in bytes from the start of the region.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct Geometry {
    pub kind: Kind,
    pub bytes_per_sector: u32,
    pub cluster_bytes: u32,
    pub fat_copies: u8,
    pub fat_offset: u64,
    pub fat_bytes: u64,
    /// The copy read first: the active FAT of FAT32 with mirroring off, or exFAT's ActiveFat.
    pub active_fat: u8,
    /// All copies are meant to hold the same values, so a difference is damage.
    pub mirrored: bool,
    /// FAT12 and FAT16 keep the root directory in a fixed area before the clusters.
    pub root_offset: u64,
    pub root_bytes: u64,
    /// FAT32 and exFAT keep the root directory in clusters starting here.
    pub root_cluster: u32,
    /// Byte offset of cluster 2, the first cluster.
    pub heap_offset: u64,
    /// Number of clusters. Valid cluster numbers are 2 to `clusters + 1`.
    pub clusters: u32,
    pub volume_bytes: u64,
    pub label: Option<String>,
    pub serial: u32,
    /// The volume was not unmounted cleanly (FAT[1] clean bit or exFAT VolumeDirty).
    pub dirty: bool,
    /// "primary" or "backup": which boot sector copy supplied this geometry.
    pub boot_source: &'static str,
}

impl Geometry {
    /// Byte offset of a cluster, if the number is valid.
    pub(crate) fn cluster_offset(&self, cluster: u32) -> Option<u64> {
        if !self.valid(cluster) {
            return None;
        }
        u64::from(cluster - 2)
            .checked_mul(u64::from(self.cluster_bytes))?
            .checked_add(self.heap_offset)
    }

    pub(crate) fn valid(&self, cluster: u32) -> bool {
        cluster >= 2 && u64::from(cluster) <= u64::from(self.clusters) + 1
    }

    /// Highest valid cluster number plus one, as an index bound.
    pub(crate) fn entries(&self) -> usize {
        self.clusters as usize + 2
    }
}

/// What one boot sector says, before anything else on the volume was read.
pub(crate) struct Boot {
    pub kind: Kind,
    pub label: Option<String>,
    pub geometry: Geometry,
}

fn power_of_two(n: u64, lo: u64, hi: u64) -> bool {
    n.is_power_of_two() && (lo..=hi).contains(&n)
}

fn label(raw: Option<&[u8]>) -> Option<String> {
    let raw = raw?;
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
    let text = text.trim_end().to_owned();
    (!text.is_empty() && text != "NO NAME").then_some(text)
}

/// Parse one sector as a FAT or exFAT boot sector. Pure: reads nothing else.
pub(crate) fn recognize(b: &[u8]) -> Option<Boot> {
    if byte(b, SIGNATURE)? != 0x55 || byte(b, SIGNATURE + 1)? != 0xaa {
        return None;
    }
    if b.get(EXFAT_NAME..EXFAT_NAME + 8)? == b"EXFAT   " {
        return exfat(b);
    }
    fat(b)
}

fn fat(b: &[u8]) -> Option<Boot> {
    let jump = byte(b, JUMP)?;
    if !(jump == 0xeb && byte(b, 2)? == 0x90 || jump == 0xe9) {
        return None;
    }
    let sector = u64::from(le16(b, BYTES_PER_SECTOR)?);
    let per_cluster = u64::from(byte(b, SECTORS_PER_CLUSTER)?);
    let reserved = u64::from(le16(b, RESERVED_SECTORS)?);
    let fats = byte(b, NUMBER_OF_FATS)?;
    let root_entries = u64::from(le16(b, ROOT_ENTRIES)?);
    let media = byte(b, MEDIA)?;
    if !power_of_two(sector, 512, 4096)
        || !power_of_two(per_cluster, 1, 128)
        || sector * per_cluster > 1 << 16
        || reserved == 0
        || !(1..=4).contains(&fats)
        || !(media == 0xf0 || media >= 0xf8)
    {
        return None;
    }
    let total = match le16(b, TOTAL_SECTORS_16)? {
        0 => u64::from(le32(b, TOTAL_SECTORS_32)?),
        n => u64::from(n),
    };
    let fat_sectors = match le16(b, FAT_SIZE_16)? {
        0 => u64::from(le32(b, FAT_SIZE_32)?),
        n => u64::from(n),
    };
    if total == 0 || fat_sectors == 0 {
        return None;
    }
    let root_sectors = (root_entries * 32).div_ceil(sector);
    let first_data = reserved
        .checked_add(u64::from(fats).checked_mul(fat_sectors)?)?
        .checked_add(root_sectors)?;
    let data_sectors = total.checked_sub(first_data)?;
    let clusters = data_sectors / per_cluster;
    if clusters == 0 {
        return None;
    }
    // fatgen103 section 4: the count of clusters alone decides the type.
    let kind = if clusters < 4085 {
        Kind::Fat12
    } else if clusters < 65525 {
        Kind::Fat16
    } else {
        Kind::Fat32
    };
    let fat32 = kind == Kind::Fat32;
    if fat32 != (root_entries == 0 && le16(b, FAT_SIZE_16)? == 0) {
        return None;
    }
    // The FAT must be large enough for every cluster.
    let entry_bits = match kind {
        Kind::Fat12 => 12,
        Kind::Fat16 => 16,
        _ => 32,
    };
    if fat_sectors * sector * 8 < (clusters + 2) * entry_bits {
        return None;
    }
    let (root_cluster, active, mirrored, label_at, id_at, sig_at) = if fat32 {
        let flags = le16(b, EXT_FLAGS)?;
        let mirrored = flags & 0x80 == 0;
        let active = if mirrored { 0 } else { (flags & 0x0f) as u8 };
        (
            le32(b, ROOT_CLUSTER)?,
            active,
            mirrored,
            VOLUME_LABEL_32,
            VOLUME_ID_32,
            BOOT_SIGNATURE_32,
        )
    } else {
        (0, 0, true, VOLUME_LABEL_16, VOLUME_ID_16, BOOT_SIGNATURE_16)
    };
    if active >= fats {
        return None;
    }
    let extended = byte(b, sig_at)? == 0x29;
    let name = if extended {
        label(b.get(label_at..label_at + 11))
    } else {
        None
    };
    let clusters = u32::try_from(clusters).ok()?;
    let geometry = Geometry {
        kind,
        bytes_per_sector: sector as u32,
        cluster_bytes: (sector * per_cluster) as u32,
        fat_copies: fats,
        fat_offset: reserved * sector,
        fat_bytes: fat_sectors.checked_mul(sector)?,
        active_fat: active,
        mirrored,
        root_offset: (reserved + u64::from(fats) * fat_sectors) * sector,
        root_bytes: root_entries * 32,
        root_cluster,
        heap_offset: first_data.checked_mul(sector)?,
        clusters,
        volume_bytes: total.checked_mul(sector)?,
        label: name.clone(),
        serial: if extended { le32(b, id_at)? } else { 0 },
        dirty: false,
        boot_source: "primary",
    };
    Some(Boot {
        kind,
        label: name,
        geometry,
    })
}

fn exfat(b: &[u8]) -> Option<Boot> {
    if byte(b, 0)? != 0xeb || byte(b, 1)? != 0x76 || byte(b, 2)? != 0x90 {
        return None;
    }
    if b.get(EXFAT_MUST_BE_ZERO..EXFAT_MUST_BE_ZERO + 53)?
        .iter()
        .any(|&x| x != 0)
    {
        return None;
    }
    let sector_shift = u32::from(byte(b, EXFAT_SECTOR_SHIFT)?);
    let cluster_shift = u32::from(byte(b, EXFAT_CLUSTER_SHIFT)?);
    if !(9..=12).contains(&sector_shift) || sector_shift + cluster_shift > 25 {
        return None;
    }
    let sector = 1u64 << sector_shift;
    let volume_sectors = le64(b, EXFAT_VOLUME_LENGTH)?;
    let fat_offset = u64::from(le32(b, EXFAT_FAT_OFFSET)?);
    let fat_length = u64::from(le32(b, EXFAT_FAT_LENGTH)?);
    let heap = u64::from(le32(b, EXFAT_HEAP_OFFSET)?);
    let clusters = le32(b, EXFAT_CLUSTER_COUNT)?;
    let root = le32(b, EXFAT_ROOT_CLUSTER)?;
    let fats = byte(b, EXFAT_NUMBER_OF_FATS)?;
    let flags = le16(b, EXFAT_VOLUME_FLAGS)?;
    // Section 3.1: the FAT follows the boot regions, the heap follows the FATs, and the
    // FAT holds an entry for every cluster.
    if fat_offset < 24
        || !(1..=2).contains(&fats)
        || clusters == 0
        || fat_length.checked_mul(sector)? < (u64::from(clusters) + 2) * 4
        || heap < fat_offset.checked_add(fat_length.checked_mul(u64::from(fats))?)?
        || volume_sectors < heap
        || root < 2
        || u64::from(root) > u64::from(clusters) + 1
    {
        return None;
    }
    let active = if fats == 2 { (flags & 1) as u8 } else { 0 };
    let geometry = Geometry {
        kind: Kind::Exfat,
        bytes_per_sector: sector as u32,
        cluster_bytes: 1u32 << (sector_shift + cluster_shift),
        fat_copies: fats,
        fat_offset: fat_offset.checked_mul(sector)?,
        fat_bytes: fat_length.checked_mul(sector)?,
        active_fat: active,
        mirrored: false,
        root_offset: 0,
        root_bytes: 0,
        root_cluster: root,
        heap_offset: heap.checked_mul(sector)?,
        clusters,
        volume_bytes: volume_sectors.checked_mul(sector)?,
        label: None,
        serial: le32(b, EXFAT_SERIAL)?,
        dirty: flags & 2 != 0,
        boot_source: "primary",
    };
    Some(Boot {
        kind: Kind::Exfat,
        label: None,
        geometry,
    })
}

/// exFAT boot checksum (section 3.4) over sectors 0..=10, skipping VolumeFlags and
/// PercentInUse in sector 0.
pub(crate) fn exfat_checksum(region: &[u8], sector: usize) -> u32 {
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

/// True when sector 11 of `region` repeats the checksum of sectors 0..=10.
pub(crate) fn exfat_region_ok(region: &[u8], sector: usize) -> bool {
    let sum = exfat_checksum(region, sector);
    let start = sector.saturating_mul(11);
    match region.get(start..start.saturating_add(sector)) {
        Some(s) if !s.is_empty() => s
            .as_chunks::<4>()
            .0
            .iter()
            .all(|c| u32::from_le_bytes(*c) == sum),
        _ => false,
    }
}

fn read_upto(media: &mut impl Media, at: u64, len: u64) -> Result<Option<Vec<u8>>> {
    if at.checked_add(len).is_none_or(|end| end > media.len()) {
        return Ok(None);
    }
    super::read_vec(media, at, len, 1 << 20).map(Some)
}

/// Read the boot sector, with the backup copies the formats keep, and say what was used.
///
/// FAT32 keeps a backup boot sector (normally sector 6) and exFAT a whole backup boot
/// region at sector 12 with a checksum. FAT12 and FAT16 have no backup. Fails when no
/// copy describes a usable volume.
pub(crate) fn open(media: &mut impl Media, notes: &mut Vec<String>) -> Result<Geometry> {
    let head = read_upto(media, 0, 4096.min(media.len()))?.unwrap_or_default();
    let primary = recognize(&head);
    let mut geometry = match primary {
        Some(boot) if boot.kind == Kind::Exfat => exfat_region(media, boot.geometry, notes)?,
        Some(boot) => {
            if boot.kind == Kind::Fat32 {
                compare_fat32_backup(media, &head, &boot.geometry, notes)?;
                check_fsinfo(media, &head, &boot.geometry, notes)?;
            }
            boot.geometry
        }
        None => backup(media, notes)?,
    };
    // A volume that claims more than the selected range is read as far as it goes.
    let available = media.len();
    if geometry.volume_bytes > available {
        notes.push(format!(
            "PARTITION_TRUNCATED the {} volume says it holds {} bytes, but only {available} bytes were selected. Clusters past the end are missing.",
            geometry.kind.name(),
            geometry.volume_bytes
        ));
    }
    let fits = available
        .saturating_sub(geometry.heap_offset)
        .checked_div(u64::from(geometry.cluster_bytes))
        .unwrap_or(0);
    if u64::from(geometry.clusters) > fits {
        geometry.clusters = u32::try_from(fits).unwrap_or(u32::MAX);
    }
    if geometry.clusters > MAX_CLUSTERS {
        return Err(invalid(format!(
            "the {} volume has {} clusters; this version reads at most {MAX_CLUSTERS}",
            geometry.kind.name(),
            geometry.clusters
        )));
    }
    if geometry
        .fat_offset
        .checked_add(geometry.fat_bytes)
        .is_none_or(|e| e > available)
    {
        return Err(invalid("the FAT lies past the end of the selected range"));
    }
    Ok(geometry)
}

fn exfat_region(
    media: &mut impl Media,
    main: Geometry,
    notes: &mut Vec<String>,
) -> Result<Geometry> {
    let sector = u64::from(main.bytes_per_sector);
    let len = sector * EXFAT_BACKUP_REGION;
    let region = read_upto(media, 0, len)?.unwrap_or_default();
    if exfat_region_ok(&region, sector as usize) {
        return Ok(main);
    }
    if let Some(backup) = read_upto(media, len, len)?
        && exfat_region_ok(&backup, sector as usize)
        && let Some(b) = recognize(&backup)
        && b.kind == Kind::Exfat
    {
        notes.push("EXFAT_BACKUP_BOOT_REGION the main exFAT boot region fails its checksum; the backup boot region at sector 12 passed and was used.".into());
        notes.push("FALLBACK_BACKUP_BOOT_SECTOR the primary exFAT boot region failed its checksum; recovered using the backup boot region at sector 12.".into());
        let mut g = b.geometry;
        g.boot_source = "backup";
        return Ok(g);
    }
    notes.push("EXFAT_BOOT_CHECKSUM_BAD the exFAT boot region fails its checksum and no intact backup was found. The main boot sector was used as it is.".into());
    Ok(main)
}

fn compare_fat32_backup(
    media: &mut impl Media,
    head: &[u8],
    g: &Geometry,
    notes: &mut Vec<String>,
) -> Result<()> {
    let at = le16(head, BACKUP_BOOT).unwrap_or(0);
    if at == 0 || at == 0xffff {
        return Ok(());
    }
    let sector = u64::from(g.bytes_per_sector);
    let Some(copy) = read_upto(media, u64::from(at) * sector, sector)? else {
        return Ok(());
    };
    // The BPB and extended BPB end at byte 90; the boot code after it may differ.
    if copy.get(..90) != head.get(..90) {
        notes.push(format!(
            "FAT_BOOT_COPIES_DIFFER the FAT32 backup boot sector {at} differs from the primary. The primary was used."
        ));
    }
    Ok(())
}

/// The primary boot sector is not usable: look where FAT32 and exFAT keep their backups.
fn backup(media: &mut impl Media, notes: &mut Vec<String>) -> Result<Geometry> {
    let mut bad_csum_exfat: Option<Geometry> = None;
    for shift in 9..=12u32 {
        let sector = 1u64 << shift;
        // exFAT: a whole backup region with its checksum.
        if let Some(region) = read_upto(media, 12 * sector, 12 * sector)?
            && let Some(b) = recognize(&region)
            && b.kind == Kind::Exfat
            && u64::from(b.geometry.bytes_per_sector) == sector
        {
            if exfat_region_ok(&region, sector as usize) {
                notes.push(
                    "EXFAT_BACKUP_BOOT_REGION the main exFAT boot sector is unusable; the backup boot region at sector 12 passed its checksum and was used."
                        .into(),
                );
                notes.push(
                    "FALLBACK_BACKUP_BOOT_SECTOR the primary exFAT boot region is unusable; recovered using the backup boot region at sector 12."
                        .into(),
                );
                let mut g = b.geometry;
                g.boot_source = "backup";
                return Ok(g);
            }
            if bad_csum_exfat.is_none() {
                let mut g = b.geometry;
                g.boot_source = "backup";
                bad_csum_exfat = Some(g);
            }
        }
        // FAT32: the backup boot sector, normally sector 6.
        if let Some(copy) = read_upto(media, 6 * sector, sector)?
            && let Some(b) = recognize(&copy)
            && b.kind == Kind::Fat32
            && u64::from(b.geometry.bytes_per_sector) == sector
        {
            notes.push("FAT_BACKUP_BOOT_SECTOR the FAT32 boot sector is unusable; the backup boot sector 6 was used.".into());
            notes.push("FALLBACK_BACKUP_BOOT_SECTOR the primary FAT32 boot sector is unusable; recovered using backup boot sector 6.".into());
            let mut g = b.geometry;
            g.boot_source = "backup";
            return Ok(g);
        }
    }
    if let Some(g) = bad_csum_exfat {
        notes.push(
            "EXFAT_BOOT_CHECKSUM_BAD the main exFAT boot sector is unusable and the backup at sector 12 fails its checksum. It was used anyway."
                .to_string(),
        );
        return Ok(g);
    }
    Err(invalid(
        "no usable FAT or exFAT boot sector: neither the primary nor a backup copy describes a volume",
    ))
}

/// The FSInfo sector of FAT32 is advisory only. A broken one is noted, never used.
fn check_fsinfo(
    media: &mut impl Media,
    head: &[u8],
    g: &Geometry,
    notes: &mut Vec<String>,
) -> Result<()> {
    if g.kind != Kind::Fat32 {
        return Ok(());
    }
    let at = u64::from(le16(head, FS_INFO).unwrap_or(0));
    if at == 0 || at == 0xffff {
        return Ok(());
    }
    let sector = u64::from(g.bytes_per_sector);
    if let Some(s) = read_upto(media, at * sector, 512)?
        && (le32(&s, FSINFO_LEAD) != Some(FSINFO_LEAD_SIG)
            || le32(&s, FSINFO_STRUCT) != Some(FSINFO_STRUCT_SIG))
    {
        notes.push("FAT_FSINFO_DAMAGED the FAT32 FSInfo sector lacks its signatures. It only holds hints and was ignored.".into());
    }
    Ok(())
}
