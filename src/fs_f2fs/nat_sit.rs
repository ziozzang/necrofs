//! F2FS NAT (Node Address Table), SIT (Segment Information Table), and SSA (Segment Summary Area).

use super::checkpoint::CheckpointPack;
use super::layout::*;
use super::superblock::Superblock;
use std::collections::BTreeMap;

/// One Node Address Table entry mapping a `nid` to its physical block address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NatEntry {
    pub version: u8,
    pub ino: u32,
    pub block_addr: u32,
}

/// One Segment Information Table entry describing valid blocks in a Main segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SitEntry {
    pub vblocks_raw: u16,
    pub valid_blocks: u16,
    pub seg_type: u8,
    pub valid_map: [u8; SIT_VALID_MAP_BYTES],
    pub mtime: u64,
}

impl SitEntry {
    /// True if block offset `blkoff` inside this segment is marked valid in `valid_map`.
    pub(crate) fn is_valid(&self, blkoff: usize) -> bool {
        test_bit_msb(&self.valid_map, blkoff)
    }

    /// Count set bits in `valid_map` across the first `blocks_per_seg` entries.
    pub(crate) fn count_valid_bits(&self, blocks_per_seg: u32) -> u16 {
        let limit = usize::try_from(blocks_per_seg)
            .unwrap_or(SIT_VALID_MAP_BYTES * 8)
            .min(SIT_VALID_MAP_BYTES * 8);
        let mut count = 0u16;
        for i in 0..limit {
            if test_bit_msb(&self.valid_map, i) {
                count = count.saturating_add(1);
            }
        }
        count
    }
}

/// One SSA reverse-mapping entry identifying the owner node and offset of a Main-area block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SsaEntry {
    pub nid: u32,
    pub version: u8,
    pub ofs_in_node: u16,
}

/// One 4 KiB Segment Summary Area block describing one Main segment.
#[derive(Clone, Debug)]
pub(crate) struct SsaBlock {
    pub entry_type: u8,
    pub entries: Vec<SsaEntry>,
    pub is_zero: bool,
}

/// Snapshot of NAT and SIT tables bound to one specific checkpoint pack.
pub(crate) struct SnapshotTables {
    nat_journal: BTreeMap<u32, NatEntry>,
    sit_journal: BTreeMap<u32, SitEntry>,
    nat_bitmap: Vec<u8>,
    sit_bitmap: Vec<u8>,
    nat_cache: BTreeMap<u32, [u8; F2FS_BLKSIZE]>,
    sit_cache: BTreeMap<u32, [u8; F2FS_BLKSIZE]>,
}

impl SnapshotTables {
    /// Build snapshot NAT/SIT view for `cp`.
    pub(crate) fn from_checkpoint(cp: &CheckpointPack) -> Self {
        let mut nat_journal = BTreeMap::new();
        for e in &cp.nat_journal {
            nat_journal.insert(
                e.nid,
                NatEntry {
                    version: e.version,
                    ino: e.ino,
                    block_addr: e.block_addr,
                },
            );
        }
        let mut sit_journal = BTreeMap::new();
        for e in &cp.sit_journal {
            sit_journal.insert(
                e.segno,
                SitEntry {
                    vblocks_raw: e.vblocks,
                    valid_blocks: e.vblocks & SIT_VBLOCKS_MASK,
                    seg_type: (e.vblocks >> SIT_VBLOCKS_SHIFT) as u8,
                    valid_map: e.valid_map,
                    mtime: e.mtime,
                },
            );
        }
        Self {
            nat_journal,
            sit_journal,
            nat_bitmap: cp.nat_ver_bitmap.clone(),
            sit_bitmap: cp.sit_ver_bitmap.clone(),
            nat_cache: BTreeMap::new(),
            sit_cache: BTreeMap::new(),
        }
    }

    fn dual_copy_blkaddr(
        base: u32,
        blk_idx: u32,
        blocks_per_seg: u32,
        log_blocks_per_seg: u32,
        seg_count: u32,
        ver_bitmap: &[u8],
    ) -> Option<u32> {
        let total_blks = seg_count.checked_mul(blocks_per_seg)?;
        let half_blks = total_blks / 2;
        if half_blks == 0 || blk_idx >= half_blks {
            return None;
        }
        let seg_off = blk_idx >> log_blocks_per_seg;
        let off_in_seg = blk_idx & (blocks_per_seg - 1);
        let pair_stride = blocks_per_seg.checked_mul(2)?;
        let mut addr = base
            .checked_add(seg_off.checked_mul(pair_stride)?)?
            .checked_add(off_in_seg)?;
        if test_bit_le(ver_bitmap, blk_idx as usize) {
            addr = addr.checked_add(blocks_per_seg)?;
        }
        let area_end = base.checked_add(total_blks)?;
        (addr < area_end).then_some(addr)
    }

    /// Resolve `nid` via checkpoint NAT journal override or dual-copy NAT table.
    pub(crate) fn lookup_nat(
        &mut self,
        media: &mut impl Media,
        sb: &Superblock,
        nid: u32,
    ) -> Option<NatEntry> {
        if nid == 0 {
            return None;
        }
        if let Some(&entry) = self.nat_journal.get(&nid) {
            return Some(entry);
        }
        let nat_blk_idx = nid / (NAT_ENTRY_PER_BLOCK as u32);
        let entry_idx = (nid % (NAT_ENTRY_PER_BLOCK as u32)) as usize;
        if !self.nat_cache.contains_key(&nat_blk_idx) {
            let blkaddr = Self::dual_copy_blkaddr(
                sb.nat_blkaddr,
                nat_blk_idx,
                sb.blocks_per_seg,
                sb.log_blocks_per_seg,
                sb.segment_count_nat,
                &self.nat_bitmap,
            )?;
            let raw = read_block(media, blkaddr).ok()?;
            self.nat_cache.insert(nat_blk_idx, raw);
        }
        let block = self.nat_cache.get(&nat_blk_idx)?;
        let base = entry_idx.checked_mul(NAT_ENTRY_SIZE)?;
        let version = *block.get(base)?;
        let ino = le32(block, base + 1)?;
        let block_addr = le32(block, base + 5)?;
        Some(NatEntry {
            version,
            ino,
            block_addr,
        })
    }

    /// Look up SIT metadata for Main segment `segno` (journal override or dual-copy SIT table).
    pub(crate) fn lookup_sit(
        &mut self,
        media: &mut impl Media,
        sb: &Superblock,
        segno: u32,
    ) -> Option<SitEntry> {
        if segno >= sb.segment_count_main {
            return None;
        }
        if let Some(entry) = self.sit_journal.get(&segno) {
            return Some(entry.clone());
        }
        let sit_blk_idx = segno / (SIT_ENTRY_PER_BLOCK as u32);
        let entry_idx = (segno % (SIT_ENTRY_PER_BLOCK as u32)) as usize;
        if !self.sit_cache.contains_key(&sit_blk_idx) {
            let blkaddr = Self::dual_copy_blkaddr(
                sb.sit_blkaddr,
                sit_blk_idx,
                sb.blocks_per_seg,
                sb.log_blocks_per_seg,
                sb.segment_count_sit,
                &self.sit_bitmap,
            )?;
            let raw = read_block(media, blkaddr).ok()?;
            self.sit_cache.insert(sit_blk_idx, raw);
        }
        let block = self.sit_cache.get(&sit_blk_idx)?;
        let base = entry_idx.checked_mul(SIT_ENTRY_SIZE)?;
        let vblocks_raw = le16(block, base)?;
        let map_slice = block.get(base + 2..base + 2 + SIT_VALID_MAP_BYTES)?;
        let mut valid_map = [0u8; SIT_VALID_MAP_BYTES];
        valid_map.copy_from_slice(map_slice);
        let mtime = le64(block, base + 2 + SIT_VALID_MAP_BYTES)?;
        Some(SitEntry {
            vblocks_raw,
            valid_blocks: vblocks_raw & SIT_VBLOCKS_MASK,
            seg_type: (vblocks_raw >> SIT_VBLOCKS_SHIFT) as u8,
            valid_map,
            mtime,
        })
    }

    /// Return `Some(true)` if `blkaddr` is valid in SIT, `Some(false)` if invalid, or `None` if
    /// outside Main area or SIT is unreadable.
    pub(crate) fn is_block_valid(
        &mut self,
        media: &mut impl Media,
        sb: &Superblock,
        blkaddr: u32,
    ) -> Option<bool> {
        let (segno, blkoff) = sb.main_seg_offset(blkaddr)?;
        let sit = self.lookup_sit(media, sb, segno)?;
        Some(sit.is_valid(blkoff))
    }
}

/// Read the SSA summary block for Main segment `segno` from `ssa_blkaddr + segno`.
pub(crate) fn read_ssa_block(
    media: &mut impl Media,
    sb: &Superblock,
    segno: u32,
) -> Option<SsaBlock> {
    if segno >= sb.segment_count_main {
        return None;
    }
    let ssa_blks = sb.segment_count_ssa.checked_mul(sb.blocks_per_seg)?;
    if segno >= ssa_blks {
        return None;
    }
    let blkaddr = sb.ssa_blkaddr.checked_add(segno)?;
    let raw = read_block(media, blkaddr).ok()?;
    let is_zero = raw.iter().all(|&b| b == 0);
    let entry_type = *raw.get(SUM_FOOTER_TYPE_OFF)?;
    let count = usize::try_from(sb.blocks_per_seg).ok()?.min(ENTRIES_IN_SUM);
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * SUM_ENTRY_SIZE;
        let (Some(nid), Some(&version), Some(ofs_in_node)) =
            (le32(&raw, base), raw.get(base + 4), le16(&raw, base + 5))
        else {
            break;
        };
        entries.push(SsaEntry {
            nid,
            version,
            ofs_in_node,
        });
    }
    Some(SsaBlock {
        entry_type,
        entries,
        is_zero,
    })
}

/// Cached SSA reverse-map reader for Main-area blocks.
#[derive(Default)]
pub(crate) struct SsaCache {
    blocks: BTreeMap<u32, Option<SsaBlock>>,
}

impl SsaCache {
    /// Look up the SSA summary entry for Main-area block address `blkaddr`.
    pub(crate) fn lookup(
        &mut self,
        media: &mut impl Media,
        sb: &Superblock,
        blkaddr: u32,
    ) -> Option<(u8, SsaEntry)> {
        let (segno, blkoff) = sb.main_seg_offset(blkaddr)?;
        let entry = self
            .blocks
            .entry(segno)
            .or_insert_with(|| read_ssa_block(media, sb, segno));
        let blk = entry.as_ref()?;
        if blk.is_zero {
            return None;
        }
        let s = *blk.entries.get(blkoff)?;
        Some((blk.entry_type, s))
    }
}
