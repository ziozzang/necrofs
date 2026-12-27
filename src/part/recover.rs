//! Filesystem-signature partition recovery (TestDisk-style) for unallocated disk regions.
//!
//! Reuses `necrofs`'s existing detectors for Ext2/3/4, FAT12/16/32/exFAT, NTFS, HFS+/HFSX, and APFS
//! without modifying any source bytes.

use crate::disk::probe::{self, ExtSuper};
use crate::error::Result;
use crate::fs_ext::layout as ext;
use serde::Serialize;

const STEP: u64 = 512;
const CHUNK: usize = 1 << 20;
const PROBE_HEAD: usize = 8192;
const MAX_CANDIDATES: usize = 128;

/// One filesystem discovered inside an unallocated/unlisted region of a disk.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct RecoveredFs {
    pub start_byte: u64,
    pub len_bytes: u64,
    pub filesystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub type_alias: &'static str,
    pub confirmed: bool,
}

fn read_opt(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    let end = offset.checked_add(len as u64)?;
    if end > disk_size {
        return None;
    }
    let mut buf = vec![0u8; len];
    read_at(offset, &mut buf).ok()?;
    Some(buf)
}

fn probe_ext_at(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    super_off: u64,
) -> Option<(u64, ExtSuper, bool)> {
    let raw = read_opt(read_at, disk_size, super_off, ext::SUPER_SIZE)?;
    let copy = probe::ext_super(&raw)?;
    if copy.group >= copy.groups {
        return None;
    }
    let start = super_off.checked_sub(copy.copy_offset(copy.group)?)?;
    let confirmed = if copy.group != 0 {
        let primary_off = start.checked_add(copy.copy_offset(0)?)?;
        read_opt(read_at, disk_size, primary_off, ext::SUPER_SIZE)
            .and_then(|b| probe::ext_super(&b))
            .is_some_and(|p| p.uuid == copy.uuid && p.group == 0)
    } else if copy.groups >= 2 {
        let backup_off = start.checked_add(copy.copy_offset(1)?)?;
        read_opt(read_at, disk_size, backup_off, ext::SUPER_SIZE)
            .and_then(|b| probe::ext_super(&b))
            .is_some_and(|b| b.uuid == copy.uuid)
    } else {
        // Single-group Ext filesystem has no backup superblock; accept cautiously.
        false
    };
    Some((start, copy, confirmed))
}

/// Scan all byte ranges in `gaps` (`(start_byte, end_byte_exclusive)`) for recognizable
/// filesystems that do not overlap existing partitions or each other.
pub(crate) fn scan_gaps(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    sector_size: u32,
    gaps: &[(u64, u64)],
) -> Vec<RecoveredFs> {
    let sec = u64::from(sector_size.max(512));
    let mut found: Vec<RecoveredFs> = Vec::new();
    let mut ext_seen: Vec<(u64, u64, [u8; 16])> = Vec::new();
    let mut buf = vec![0u8; CHUNK];

    let overlaps_found = |start: u64, len: u64, list: &[RecoveredFs]| -> bool {
        let end = start.saturating_add(len);
        list.iter()
            .any(|f| start < f.start_byte.saturating_add(f.len_bytes) && f.start_byte < end)
    };

    for &(gap_start, gap_end) in gaps {
        let start_aligned = gap_start.next_multiple_of(STEP);
        let end_clamped = gap_end.min(disk_size);
        let mut pos = start_aligned;
        while pos < end_clamped && found.len() < MAX_CANDIDATES {
            // Skip past any filesystem already discovered inside this gap.
            if let Some(skip_to) = found
                .iter()
                .filter(|f| f.start_byte <= pos && pos < f.start_byte.saturating_add(f.len_bytes))
                .map(|f| f.start_byte.saturating_add(f.len_bytes))
                .max()
            {
                pos = skip_to.next_multiple_of(STEP);
                continue;
            }
            let take = (end_clamped - pos).min(CHUNK as u64) as usize;
            let Some(chunk) = buf.get_mut(..take) else {
                break;
            };
            if read_at(pos, chunk).is_err() {
                pos = pos.saturating_add(4096.min(take as u64)).max(pos + STEP);
                continue;
            }
            let mut off = 0usize;
            let mut jumped = false;
            while off < take && found.len() < MAX_CANDIDATES {
                let at = pos + off as u64;
                if at < start_aligned || at >= end_clamped {
                    break;
                }
                // 1) Ext2/3/4 superblock check at `at + 1024`.
                let ext_magic_off = off + ext::MAGIC;
                if chunk.get(ext_magic_off..ext_magic_off + 2) == Some(&[0x53, 0xef])
                    && let Some((fs_start, copy, confirmed)) = probe_ext_at(read_at, disk_size, at)
                    && fs_start >= gap_start
                    && let Some(raw_len) = copy.bytes()
                {
                    let len = raw_len.div_ceil(sec).saturating_mul(sec);
                    let fs_end = fs_start.saturating_add(len);
                    let is_journal_copy = ext_seen.iter().any(|(s, e, uuid)| {
                        *uuid == copy.uuid && *s != fs_start && (*s..*e).contains(&at)
                    });
                    if !is_journal_copy
                        && fs_start.is_multiple_of(sec)
                        && fs_end <= end_clamped
                        && !overlaps_found(fs_start, len, &found)
                    {
                        ext_seen.push((fs_start, fs_end, copy.uuid));
                        found.push(RecoveredFs {
                            start_byte: fs_start,
                            len_bytes: len,
                            filesystem: copy.kind.name().into(),
                            label: copy.label,
                            type_alias: "linux",
                            confirmed,
                        });
                        if confirmed && fs_end > at {
                            let next_off = fs_end.saturating_sub(pos);
                            if next_off < take as u64 {
                                off = (next_off as usize).next_multiple_of(STEP as usize);
                                continue;
                            }
                            pos = fs_end.next_multiple_of(STEP);
                            jumped = true;
                            break;
                        }
                    }
                }
                // 2) Boot-sector and header-based filesystems starting at `at`.
                if at.is_multiple_of(sec) && !overlaps_found(at, sec, &found) {
                    let avail = chunk.len() - off;
                    let head = if avail >= PROBE_HEAD || at + avail as u64 >= disk_size {
                        chunk[off..off + avail.min(PROBE_HEAD)].to_vec()
                    } else {
                        let want = (disk_size - at).min(PROBE_HEAD as u64) as usize;
                        read_opt(read_at, disk_size, at, want).unwrap_or_default()
                    };
                    let mut candidate: Option<RecoveredFs> = None;
                    if head.len() >= 512 {
                        if let Some((fat_kind, vol_bytes, label)) =
                            crate::fs_fat::probe_geometry(&head[..512])
                        {
                            let len = vol_bytes.div_ceil(sec).saturating_mul(sec);
                            if len > 0 && at.saturating_add(len) <= end_clamped {
                                candidate = Some(RecoveredFs {
                                    start_byte: at,
                                    len_bytes: len,
                                    filesystem: fat_kind.name().into(),
                                    label,
                                    type_alias: match fat_kind {
                                        crate::fs_fat::Kind::Fat16 => "fat16",
                                        crate::fs_fat::Kind::Fat32 => "fat32",
                                        crate::fs_fat::Kind::Exfat => "exfat",
                                        crate::fs_fat::Kind::Fat12 => "fat12",
                                    },
                                    confirmed: true,
                                });
                            }
                        } else if let Some(ntfs) = crate::fs_ntfs::probe(&head[..512]) {
                            // NTFS total_sectors excludes the trailing backup boot sector by 1 sector.
                            let vol_bytes = ntfs
                                .total_sectors
                                .saturating_add(1)
                                .saturating_mul(u64::from(ntfs.bytes_per_sector));
                            let len = vol_bytes.div_ceil(sec).saturating_mul(sec);
                            if len > 0 && at.saturating_add(len) <= end_clamped {
                                candidate = Some(RecoveredFs {
                                    start_byte: at,
                                    len_bytes: len,
                                    filesystem: "ntfs".into(),
                                    label: None,
                                    type_alias: "ntfs",
                                    confirmed: true,
                                });
                            }
                        } else if let Some((mac_kind, vol_bytes)) =
                            crate::fs_mac::probe_geometry(&head)
                        {
                            let len = vol_bytes.div_ceil(sec).saturating_mul(sec);
                            if len > 0 && at.saturating_add(len) <= end_clamped {
                                candidate = Some(RecoveredFs {
                                    start_byte: at,
                                    len_bytes: len,
                                    filesystem: mac_kind.name().into(),
                                    label: None,
                                    type_alias: match mac_kind {
                                        crate::fs_mac::MacKind::Apfs => "apfs",
                                        _ => "hfs+",
                                    },
                                    confirmed: true,
                                });
                            }
                        }
                    }
                    if let Some(c) = candidate
                        && !overlaps_found(c.start_byte, c.len_bytes, &found)
                    {
                        let end = c.start_byte.saturating_add(c.len_bytes);
                        found.push(c);
                        let next_off = end.saturating_sub(pos);
                        if next_off < take as u64 {
                            off = (next_off as usize).next_multiple_of(STEP as usize);
                            continue;
                        }
                        pos = end.next_multiple_of(STEP);
                        jumped = true;
                        break;
                    }
                }
                off += STEP as usize;
            }
            if !jumped {
                pos = pos.saturating_add(take as u64);
            }
        }
    }
    found.sort_by_key(|f| f.start_byte);
    found
}
