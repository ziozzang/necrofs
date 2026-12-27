//! Dual F2FS checkpoint packs (CP Pack 1 & CP Pack 2), version bitmaps, and NAT/SIT journals.

use super::layout::*;
use super::superblock::Superblock;
use crate::error::Result;
use serde::Serialize;

/// One NAT journal entry carried inside a checkpoint summary block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NatJournalEntry {
    pub nid: u32,
    pub version: u8,
    pub ino: u32,
    pub block_addr: u32,
}

/// One SIT journal entry carried inside a checkpoint summary block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SitJournalEntry {
    pub segno: u32,
    pub vblocks: u16,
    pub valid_map: [u8; SIT_VALID_MAP_BYTES],
    pub mtime: u64,
}

/// One parsed checkpoint pack.
#[derive(Clone, Debug)]
pub(crate) struct CheckpointPack {
    /// Pack number: `1` (at `cp_blkaddr`) or `2` (at `cp_blkaddr + blocks_per_seg`).
    pub pack: u8,
    pub start_blkaddr: u32,
    pub checkpoint_ver: u64,
    pub user_block_count: u64,
    pub valid_block_count: u64,
    pub free_segment_count: u32,
    pub ckpt_flags: u32,
    pub cp_pack_total_block_count: u32,
    pub valid_node_count: u32,
    pub valid_inode_count: u32,
    pub elapsed_time: u64,
    pub sit_ver_bitmap: Vec<u8>,
    pub nat_ver_bitmap: Vec<u8>,
    pub nat_journal: Vec<NatJournalEntry>,
    pub sit_journal: Vec<SitJournalEntry>,
    pub footer_ok: bool,
}

impl CheckpointPack {
    /// True when the checkpoint indicates a clean unmount (`CP_UMOUNT_FLAG`).
    pub(crate) fn clean_unmount(&self) -> bool {
        (self.ckpt_flags & CP_UMOUNT_FLAG) != 0
    }

    /// True when `CP_ERROR_FLAG` is set.
    pub(crate) fn has_error_flag(&self) -> bool {
        (self.ckpt_flags & CP_ERROR_FLAG) != 0
    }

    /// True when `CP_FSCK_FLAG` is set.
    pub(crate) fn needs_fsck(&self) -> bool {
        (self.ckpt_flags & CP_FSCK_FLAG) != 0
    }

    /// Human-readable checkpoint flag names.
    pub(crate) fn flag_names(&self) -> Vec<&'static str> {
        const BITS: &[(u32, &str)] = &[
            (CP_UMOUNT_FLAG, "umount"),
            (CP_ORPHAN_PRESENT_FLAG, "orphan_present"),
            (CP_COMPACT_SUM_FLAG, "compact_sum"),
            (CP_ERROR_FLAG, "error"),
            (CP_FSCK_FLAG, "fsck"),
            (CP_FASTBOOT_FLAG, "fastboot"),
            (CP_NAT_BITS_FLAG, "nat_bits"),
            (CP_LARGE_NAT_BITMAP_FLAG, "large_nat_bitmap"),
        ];
        BITS.iter()
            .filter_map(|&(bit, name)| ((self.ckpt_flags & bit) != 0).then_some(name))
            .collect()
    }

    /// Serializable summary for `inspect` / `journal`.
    pub(crate) fn summary(&self) -> CheckpointSummary {
        CheckpointSummary {
            pack: self.pack,
            start_blkaddr: self.start_blkaddr,
            checkpoint_ver: self.checkpoint_ver,
            flags: self.flag_names(),
            user_block_count: self.user_block_count,
            valid_block_count: self.valid_block_count,
            free_segment_count: self.free_segment_count,
            valid_node_count: self.valid_node_count,
            valid_inode_count: self.valid_inode_count,
            cp_pack_total_block_count: self.cp_pack_total_block_count,
            nat_journal_entries: self.nat_journal.len(),
            sit_journal_entries: self.sit_journal.len(),
            elapsed_time: self.elapsed_time,
            footer_ok: self.footer_ok,
        }
    }
}

/// Serializable summary of one valid checkpoint pack.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct CheckpointSummary {
    pub pack: u8,
    pub start_blkaddr: u32,
    pub checkpoint_ver: u64,
    pub flags: Vec<&'static str>,
    pub user_block_count: u64,
    pub valid_block_count: u64,
    pub free_segment_count: u32,
    pub valid_node_count: u32,
    pub valid_inode_count: u32,
    pub cp_pack_total_block_count: u32,
    pub nat_journal_entries: usize,
    pub sit_journal_entries: usize,
    pub elapsed_time: u64,
    pub footer_ok: bool,
}

/// Validation outcome for one checkpoint slot (for `check` diagnostics).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PackStatus {
    Valid { ver: u64, footer_ok: bool },
    BadChecksum { stored: u32, computed: u32 },
    FooterMismatch { header_ver: u64, footer_ver: u64 },
    BadBounds,
    Unreadable,
}

/// Both checkpoint packs loaded from an F2FS volume.
#[derive(Clone, Debug)]
pub(crate) struct DualCheckpoints {
    /// Latest valid checkpoint pack (drives the live view).
    pub current: CheckpointPack,
    /// Earlier valid checkpoint pack, if both packs passed validation and have distinct versions.
    pub previous: Option<CheckpointPack>,
    pub pack1_status: PackStatus,
    pub pack2_status: PackStatus,
    /// Pack number (1 or 2) that failed validation or root-inode lookup when fallback occurred.
    pub fallback_from_pack: Option<u8>,
    /// Human-readable reason for automatic checkpoint fallback, if any.
    pub fallback_reason: Option<String>,
}

fn validate_cp_crc(block: &[u8; F2FS_BLKSIZE]) -> std::result::Result<u32, PackStatus> {
    let csum_off = le32(block, CP_CHECKSUM_OFFSET).ok_or(PackStatus::BadBounds)?;
    let off = usize::try_from(csum_off).map_err(|_| PackStatus::BadBounds)?;
    if off < CP_SIT_NAT_VERSION_BITMAP || off.checked_add(4).is_none_or(|e| e > F2FS_BLKSIZE) {
        return Err(PackStatus::BadBounds);
    }
    let stored = le32(block, off).ok_or(PackStatus::BadBounds)?;
    let computed = f2fs_crc32(&block[..off]);
    if stored != computed {
        return Err(PackStatus::BadChecksum { stored, computed });
    }
    Ok(csum_off)
}

fn parse_nat_journal_entries(slice: &[u8], count: usize) -> Vec<NatJournalEntry> {
    let max_fit = slice.len() / NAT_JOURNAL_ENTRY_SIZE;
    let take = count.min(max_fit);
    let mut out = Vec::with_capacity(take);
    for i in 0..take {
        let base = i * NAT_JOURNAL_ENTRY_SIZE;
        let (Some(nid), Some(&version), Some(ino), Some(block_addr)) = (
            le32(slice, base),
            slice.get(base + 4),
            le32(slice, base + 5),
            le32(slice, base + 9),
        ) else {
            break;
        };
        out.push(NatJournalEntry {
            nid,
            version,
            ino,
            block_addr,
        });
    }
    out
}

fn parse_sit_journal_entries(slice: &[u8], count: usize) -> Vec<SitJournalEntry> {
    let max_fit = slice.len() / SIT_JOURNAL_ENTRY_SIZE;
    let take = count.min(max_fit);
    let mut out = Vec::with_capacity(take);
    for i in 0..take {
        let base = i * SIT_JOURNAL_ENTRY_SIZE;
        let (Some(segno), Some(vblocks), Some(map_slice), Some(mtime)) = (
            le32(slice, base),
            le16(slice, base + 4),
            slice.get(base + 6..base + 6 + SIT_VALID_MAP_BYTES),
            le64(slice, base + 6 + SIT_VALID_MAP_BYTES),
        ) else {
            break;
        };
        let mut valid_map = [0u8; SIT_VALID_MAP_BYTES];
        valid_map.copy_from_slice(map_slice);
        out.push(SitJournalEntry {
            segno,
            vblocks,
            valid_map,
            mtime,
        });
    }
    out
}

fn read_pack(
    media: &mut impl Media,
    sb: &Superblock,
    pack: u8,
    start_blk: u32,
) -> (Option<CheckpointPack>, PackStatus) {
    let Ok(hdr) = read_block(media, start_blk) else {
        return (None, PackStatus::Unreadable);
    };
    let csum_off = match validate_cp_crc(&hdr) {
        Ok(off) => off,
        Err(st) => return (None, st),
    };
    let (
        Some(checkpoint_ver),
        Some(user_block_count),
        Some(valid_block_count),
        Some(free_segment_count),
        Some(ckpt_flags),
        Some(cp_pack_total_block_count),
        Some(cp_pack_start_sum),
        Some(valid_node_count),
        Some(valid_inode_count),
        Some(sit_ver_bitmap_bytesize),
        Some(nat_ver_bitmap_bytesize),
        Some(elapsed_time),
    ) = (
        le64(&hdr, CP_VER),
        le64(&hdr, CP_USER_BLOCK_COUNT),
        le64(&hdr, CP_VALID_BLOCK_COUNT),
        le32(&hdr, CP_FREE_SEGMENT_COUNT),
        le32(&hdr, CP_FLAGS),
        le32(&hdr, CP_PACK_TOTAL_BLOCK_COUNT),
        le32(&hdr, CP_PACK_START_SUM),
        le32(&hdr, CP_VALID_NODE_COUNT),
        le32(&hdr, CP_VALID_INODE_COUNT),
        le32(&hdr, CP_SIT_VER_BITMAP_BYTESIZE),
        le32(&hdr, CP_NAT_VER_BITMAP_BYTESIZE),
        le64(&hdr, CP_ELAPSED_TIME),
    )
    else {
        return (None, PackStatus::BadBounds);
    };
    if cp_pack_total_block_count < 2
        || cp_pack_total_block_count > sb.blocks_per_seg
        || cp_pack_start_sum >= cp_pack_total_block_count
    {
        return (None, PackStatus::BadBounds);
    }

    // Validate backup checkpoint block at end of pack.
    let footer_blk = match start_blk.checked_add(cp_pack_total_block_count - 1) {
        Some(b) => b,
        None => return (None, PackStatus::BadBounds),
    };
    let footer_ok = match read_block(media, footer_blk) {
        Ok(ftr) => match validate_cp_crc(&ftr) {
            Ok(_) => {
                let fver = le64(&ftr, CP_VER).unwrap_or(u64::MAX);
                if fver != checkpoint_ver {
                    return (
                        None,
                        PackStatus::FooterMismatch {
                            header_ver: checkpoint_ver,
                            footer_ver: fver,
                        },
                    );
                }
                true
            }
            Err(_) => false,
        },
        Err(_) => false,
    };

    // Assemble SIT and NAT version bitmaps from header + optional `cp_payload` blocks.
    let csum_pos = csum_off as usize;
    let mut bitmap_buf = Vec::new();
    if let Some(inline_bm) = hdr.get(CP_SIT_NAT_VERSION_BITMAP..csum_pos) {
        bitmap_buf.extend_from_slice(inline_bm);
    }
    let payload_blocks = sb
        .cp_payload
        .min(cp_pack_start_sum.saturating_sub(1))
        .min(cp_pack_total_block_count.saturating_sub(2));
    for i in 1..=payload_blocks {
        if let Some(pblk) = start_blk.checked_add(i)
            && let Ok(raw) = read_block(media, pblk)
        {
            bitmap_buf.extend_from_slice(&raw);
        }
    }
    let sit_sz = sit_ver_bitmap_bytesize as usize;
    let nat_sz = nat_ver_bitmap_bytesize as usize;
    let total_bm = sit_sz.saturating_add(nat_sz);
    let (sit_ver_bitmap, nat_ver_bitmap) = if (ckpt_flags & CP_LARGE_NAT_BITMAP_FLAG) != 0 {
        let nat_end = nat_sz.min(bitmap_buf.len());
        let sit_end = total_bm.min(bitmap_buf.len());
        let nat = bitmap_buf.get(..nat_end).unwrap_or_default().to_vec();
        let sit = bitmap_buf
            .get(nat_end..sit_end)
            .unwrap_or_default()
            .to_vec();
        (sit, nat)
    } else {
        let sit_end = sit_sz.min(bitmap_buf.len());
        let nat_end = total_bm.min(bitmap_buf.len());
        let sit = bitmap_buf.get(..sit_end).unwrap_or_default().to_vec();
        let nat = bitmap_buf
            .get(sit_end..nat_end)
            .unwrap_or_default()
            .to_vec();
        (sit, nat)
    };

    // Parse checkpoint summary NAT/SIT journal entries.
    let mut nat_journal = Vec::new();
    let mut sit_journal = Vec::new();
    let last_sum_blk = cp_pack_total_block_count.saturating_sub(1);
    if (ckpt_flags & CP_COMPACT_SUM_FLAG) != 0 {
        if cp_pack_start_sum < last_sum_blk
            && let Some(sum_blkaddr) = start_blk.checked_add(cp_pack_start_sum)
            && let Ok(sum) = read_block(media, sum_blkaddr)
        {
            let mut off = 0usize;
            if let Some(n_nats) = le16(&sum, off).map(usize::from) {
                off += 2;
                let nat_bytes = n_nats.saturating_mul(NAT_JOURNAL_ENTRY_SIZE);
                if off.checked_add(nat_bytes).is_some_and(|e| e <= sum.len()) {
                    nat_journal = parse_nat_journal_entries(&sum[off..off + nat_bytes], n_nats);
                    off += nat_bytes;
                }
            }
            if let Some(n_sits) = le16(&sum, off).map(usize::from) {
                off += 2;
                let sit_bytes = n_sits.saturating_mul(SIT_JOURNAL_ENTRY_SIZE);
                if off.checked_add(sit_bytes).is_some_and(|e| e <= sum.len()) {
                    sit_journal = parse_sit_journal_entries(&sum[off..off + sit_bytes], n_sits);
                }
            }
        }
    } else {
        // Normal summary blocks: HOT_DATA summary holds NAT journal; COLD_DATA summary holds SIT journal.
        if cp_pack_start_sum < last_sum_blk
            && let Some(hot_blk) = start_blk.checked_add(cp_pack_start_sum)
            && let Ok(sum) = read_block(media, hot_blk)
            && let Some(n_nats) = le16(&sum, SUM_JOURNAL_COUNT_OFF).map(usize::from)
            && n_nats <= NAT_JOURNAL_ENTRIES_MAX
            && let Some(slice) = sum.get(SUM_JOURNAL_DATA_OFF..SUM_FOOTER_OFF)
        {
            nat_journal = parse_nat_journal_entries(slice, n_nats);
        }
        if let Some(cold_off) = cp_pack_start_sum.checked_add(1)
            && cold_off < last_sum_blk
            && let Some(cold_blk) = start_blk.checked_add(cold_off)
            && let Ok(sum) = read_block(media, cold_blk)
            && let Some(n_sits) = le16(&sum, SUM_JOURNAL_COUNT_OFF).map(usize::from)
            && n_sits <= SIT_JOURNAL_ENTRIES_MAX
            && let Some(slice) = sum.get(SUM_JOURNAL_DATA_OFF..SUM_FOOTER_OFF)
        {
            sit_journal = parse_sit_journal_entries(slice, n_sits);
        }
    }

    let status = PackStatus::Valid {
        ver: checkpoint_ver,
        footer_ok,
    };
    (
        Some(CheckpointPack {
            pack,
            start_blkaddr: start_blk,
            checkpoint_ver,
            user_block_count,
            valid_block_count,
            free_segment_count,
            ckpt_flags,
            cp_pack_total_block_count,
            valid_node_count,
            valid_inode_count,
            elapsed_time,
            sit_ver_bitmap,
            nat_ver_bitmap,
            nat_journal,
            sit_journal,
            footer_ok,
        }),
        status,
    )
}

/// Read both checkpoint packs from `cp_blkaddr` (Pack 1) and `cp_blkaddr + blocks_per_seg` (Pack 2).
///
/// Selects the highest valid `checkpoint_ver` as `current` and retains the earlier valid pack
/// (when both are valid and distinct) as `previous` for pre-deletion recovery.
pub(crate) fn read_dual(media: &mut impl Media, sb: &Superblock) -> Result<DualCheckpoints> {
    let p1_blk = sb.cp_blkaddr;
    let p2_blk = sb
        .cp_blkaddr
        .checked_add(sb.blocks_per_seg)
        .ok_or_else(|| invalid("F2FS CP pack 2 block address overflow"))?;
    let (p1, s1) = read_pack(media, sb, 1, p1_blk);
    let (p2, s2) = read_pack(media, sb, 2, p2_blk);

    let (current, previous, fallback_from_pack, fallback_reason) = match (p1, p2) {
        (Some(a), Some(b)) => {
            if b.checkpoint_ver > a.checkpoint_ver {
                (b, Some(a), None, None)
            } else if a.checkpoint_ver > b.checkpoint_ver {
                (a, Some(b), None, None)
            } else {
                (a, None, None, None)
            }
        }
        (Some(a), None) => (
            a.clone(),
            None,
            Some(2),
            Some(format!(
                "checkpoint pack 2 failed validation ({s2:?}); recovered using intact checkpoint pack 1 (version {}).",
                a.checkpoint_ver
            )),
        ),
        (None, Some(b)) => (
            b.clone(),
            None,
            Some(1),
            Some(format!(
                "checkpoint pack 1 failed validation ({s1:?}); recovered using intact checkpoint pack 2 (version {}).",
                b.checkpoint_ver
            )),
        ),
        (None, None) => {
            return Err(invalid(format!(
                "no valid F2FS checkpoint pack found (CP1: {s1:?}, CP2: {s2:?})"
            )));
        }
    };

    Ok(DualCheckpoints {
        current,
        previous,
        pack1_status: s1,
        pack2_status: s2,
        fallback_from_pack,
        fallback_reason,
    })
}
