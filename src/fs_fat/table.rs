//! The file allocation table: every copy read, compared and merged, and cluster chains
//! followed with cycle and range checks (fatgen103 section 4; exFAT specification
//! section 4.1). exFAT's allocation bitmap (section 7.1) lives here as well.
use super::{Kind, Media, boot::Geometry, invalid, le32};
use crate::error::Result;
use std::collections::HashSet;

/// Normalized FAT values. Any other value is the next cluster as stored, which may be out
/// of range; the chain walk decides.
pub(super) const FREE: u32 = 0;
pub(super) const END: u32 = u32::MAX;
pub(super) const BAD: u32 = u32::MAX - 1;
/// Reserved values that are neither a cluster number, a bad mark nor an end mark.
pub(super) const RESERVED: u32 = 1;

/// Bytes read from a FAT copy at a time.
const CHUNK: usize = 4 << 20;

/// A fixed-size set of cluster numbers.
#[derive(Clone, Default)]
pub(super) struct Bits(Vec<u64>);

impl Bits {
    pub(super) fn new(len: usize) -> Self {
        Self(vec![0; len.div_ceil(64)])
    }
    pub(super) fn get(&self, i: usize) -> bool {
        self.0.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 != 0)
    }
    /// Set a bit and return whether it was set before. Out of range does nothing.
    pub(super) fn set(&mut self, i: usize) -> bool {
        match self.0.get_mut(i / 64) {
            Some(w) => {
                let before = *w >> (i % 64) & 1 != 0;
                *w |= 1 << (i % 64);
                before
            }
            None => false,
        }
    }
}

/// How a chain ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// An end-of-chain mark.
    End,
    /// The next entry was free: the chain was cut.
    Free,
    /// The next entry marks a bad cluster.
    Bad,
    /// The next entry names a cluster outside the volume, or a reserved value.
    OutOfRange(u32),
    /// The next entry points back into the chain.
    Cycle,
    /// The chain reached the length the caller allowed without an end mark.
    Limit,
}

impl Stop {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::End => "end",
            Self::Free => "FAT_CHAIN_CUT",
            Self::Bad => "FAT_CHAIN_BAD_CLUSTER",
            Self::OutOfRange(_) => "FAT_CHAIN_OUT_OF_RANGE",
            Self::Cycle => "FAT_CHAIN_CYCLE",
            Self::Limit => "FAT_CHAIN_TOO_LONG",
        }
    }
}

/// A followed chain as runs of consecutive clusters.
pub(crate) struct Chain {
    /// (first cluster, number of clusters)
    pub runs: Vec<(u32, u32)>,
    pub clusters: u64,
    pub stop: Stop,
    /// Some entry on the way differs between the FAT copies.
    pub disagree: bool,
}

pub(crate) struct Table {
    next: Vec<u32>,
    disagree: Bits,
    /// Entries whose copies differ.
    pub differing: u64,
    /// FAT copies that could not be read at all.
    pub unreadable_copies: u8,
    /// FAT[1] says the volume was not unmounted cleanly (FAT16 and FAT32).
    pub dirty: bool,
    /// FAT[1] says a disk error was seen (FAT16 and FAT32).
    pub hard_error: bool,
}

fn normalize(kind: Kind, raw: u32) -> u32 {
    match kind {
        Kind::Fat12 => match raw & 0xfff {
            0 => FREE,
            super::layout::FAT12_BAD => BAD,
            v if v >= 0xff8 => END,
            1 => RESERVED,
            v => v,
        },
        Kind::Fat16 => match raw & 0xffff {
            0 => FREE,
            super::layout::FAT16_BAD => BAD,
            v if v >= 0xfff8 => END,
            1 => RESERVED,
            v => v,
        },
        Kind::Fat32 => match raw & super::layout::FAT32_MASK {
            0 => FREE,
            super::layout::FAT32_BAD => BAD,
            v if v >= 0x0fff_fff8 => END,
            1 => RESERVED,
            v => v,
        },
        Kind::Exfat => match raw {
            0 => FREE,
            super::layout::EXFAT_BAD => BAD,
            u32::MAX => END,
            v if v >= 0xffff_fff8 || v == 1 => RESERVED,
            v => v,
        },
    }
}

/// Decode the raw entry `i` of a FAT held in `bytes`, starting at entry `first`.
fn raw_entry(kind: Kind, bytes: &[u8], i: usize) -> Option<u32> {
    match kind {
        Kind::Fat12 => {
            let at = i.checked_add(i / 2)?;
            let pair = u32::from(super::le16(bytes, at)?);
            Some(if i % 2 == 1 { pair >> 4 } else { pair & 0xfff })
        }
        Kind::Fat16 => super::le16(bytes, i.checked_mul(2)?).map(u32::from),
        Kind::Fat32 | Kind::Exfat => le32(bytes, i.checked_mul(4)?),
    }
}

fn plausible(g: &Geometry, v: u32) -> bool {
    matches!(v, FREE | END | BAD) || g.valid(v)
}

impl Table {
    /// Read every FAT copy and merge them.
    ///
    /// The active copy is the base. Where a mirrored copy differs, a value naming no
    /// valid cluster yields to a plausible one, and a free entry yields to a used one, so
    /// that clusters any copy still claims are never offered as free. Each such entry is
    /// counted and remembered, and chains through it are flagged. exFAT copies are not
    /// mirrors (TexFAT) and only the active one is read.
    pub(crate) fn read(media: &mut impl Media, g: &Geometry) -> Result<Self> {
        let entries = g.entries();
        let bytes_needed = match g.kind {
            Kind::Fat12 => (entries as u64 * 3).div_ceil(2),
            Kind::Fat16 => entries as u64 * 2,
            _ => entries as u64 * 4,
        };
        if bytes_needed > g.fat_bytes {
            return Err(invalid(
                "the FAT is smaller than its cluster count requires",
            ));
        }
        let copies: Vec<u8> = if g.mirrored {
            std::iter::once(g.active_fat)
                .chain((0..g.fat_copies).filter(|&c| c != g.active_fat))
                .collect()
        } else {
            vec![g.active_fat]
        };
        let mut reachable = Vec::with_capacity(copies.len());
        let mut unreadable_copies = 0u8;
        for copy in copies {
            let start = u64::from(copy)
                .checked_mul(g.fat_bytes)
                .and_then(|o| o.checked_add(g.fat_offset))
                .ok_or_else(|| invalid("FAT copy offset overflows"))?;
            if start
                .checked_add(bytes_needed)
                .is_none_or(|e| e > media.len())
            {
                unreadable_copies = unreadable_copies.saturating_add(1);
                continue;
            }
            reachable.push(start);
        }
        if reachable.is_empty() {
            return Err(invalid("no copy of the FAT lies inside the selected range"));
        }
        // Bound the in-memory table against a crafted cluster count before allocating.
        // FAT12 packs two entries in 3 bytes; FAT16/32/exFAT use 2 or 4 bytes per entry.
        let max_entries = media.len().saturating_add(2);
        if entries as u64 > max_entries {
            return Err(invalid(
                "the FAT cluster count exceeds what the source can hold",
            ));
        }
        let mut table = Self {
            next: vec![FREE; entries],
            disagree: Bits::new(entries),
            differing: 0,
            unreadable_copies,
            dirty: false,
            hard_error: false,
        };
        let mut base_read = false;
        for start in reachable {
            let first = !base_read;
            let ok = table.merge_copy(media, g, start, bytes_needed, first)?;
            if ok && first {
                base_read = true;
            } else if !ok {
                table.unreadable_copies += 1;
            }
        }
        if !base_read {
            return Err(invalid("no copy of the FAT lies inside the selected range"));
        }
        Ok(table)
    }

    fn merge_copy(
        &mut self,
        media: &mut impl Media,
        g: &Geometry,
        start: u64,
        bytes_needed: u64,
        first: bool,
    ) -> Result<bool> {
        let entries = self.next.len();
        // FAT12 entries straddle bytes; its table is small enough to read at once.
        let chunk_entries = match g.kind {
            Kind::Fat12 => entries,
            Kind::Fat16 => CHUNK / 2,
            _ => CHUNK / 4,
        };
        let mut i = 0usize;
        while i < entries {
            let count = chunk_entries.min(entries - i);
            let (offset, len) = match g.kind {
                Kind::Fat12 => (0, bytes_needed),
                Kind::Fat16 => (i as u64 * 2, count as u64 * 2),
                _ => (i as u64 * 4, count as u64 * 4),
            };
            let at = start
                .checked_add(offset)
                .ok_or_else(|| invalid("FAT offset overflows"))?;
            let bytes = super::read_vec(media, at, len, CHUNK as u64 * 2)?;
            for k in 0..count {
                let index = i + k;
                let local = if g.kind == Kind::Fat12 { index } else { k };
                let raw = raw_entry(g.kind, &bytes, local)
                    .ok_or_else(|| invalid("FAT entry outside its table"))?;
                if index == 1 && first {
                    match g.kind {
                        Kind::Fat16 => {
                            self.dirty = raw & 0x8000 == 0;
                            self.hard_error = raw & 0x4000 == 0;
                        }
                        Kind::Fat32 => {
                            self.dirty = raw & 0x0800_0000 == 0;
                            self.hard_error = raw & 0x0400_0000 == 0;
                        }
                        _ => {}
                    }
                }
                if index < 2 {
                    continue; // Entries 0 and 1 are reserved.
                }
                let value = normalize(g.kind, raw);
                let Some(slot) = self.next.get_mut(index) else {
                    continue;
                };
                if first {
                    *slot = value;
                } else if *slot != value {
                    self.differing += 1;
                    self.disagree.set(index);
                    let keep = *slot;
                    if !plausible(g, keep) && plausible(g, value) || keep == FREE {
                        *slot = value;
                    }
                }
            }
            i += count;
        }
        Ok(true)
    }

    /// The merged value of a cluster's entry.
    pub(super) fn get(&self, cluster: u32) -> u32 {
        self.next.get(cluster as usize).copied().unwrap_or(RESERVED)
    }

    /// True unless the merged FAT marks the cluster free.
    pub(crate) fn used(&self, cluster: u32) -> bool {
        self.get(cluster) != FREE
    }

    pub(super) fn disagrees(&self, cluster: u32) -> bool {
        self.disagree.get(cluster as usize)
    }

    /// Follow a chain from `first` for at most `limit` clusters.
    pub(crate) fn chain(&self, g: &Geometry, first: u32, limit: u64) -> Chain {
        let mut chain = Chain {
            runs: Vec::new(),
            clusters: 0,
            stop: Stop::End,
            disagree: false,
        };
        if !g.valid(first) {
            chain.stop = Stop::OutOfRange(first);
            return chain;
        }
        let mut seen = HashSet::new();
        let mut cur = first;
        loop {
            seen.insert(cur);
            match chain.runs.last_mut() {
                Some((start, len)) if start.checked_add(*len) == Some(cur) => *len += 1,
                _ => chain.runs.push((cur, 1)),
            }
            chain.clusters += 1;
            chain.disagree |= self.disagrees(cur);
            let next = self.get(cur);
            if chain.clusters >= limit && next != END {
                chain.stop = Stop::Limit;
                return chain;
            }
            chain.stop = match next {
                END => Stop::End,
                FREE => Stop::Free,
                BAD => Stop::Bad,
                n if !g.valid(n) => Stop::OutOfRange(n),
                n if seen.contains(&n) => Stop::Cycle,
                n => {
                    cur = n;
                    continue;
                }
            };
            return chain;
        }
    }
}

/// exFAT allocation bitmap: bit 0 of byte 0 is cluster 2.
pub(crate) struct Bitmap(Vec<u8>);

impl Bitmap {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    /// Out-of-range clusters count as used, so they are never offered as free.
    pub(crate) fn used(&self, cluster: u32) -> bool {
        let Some(i) = (cluster as usize).checked_sub(2) else {
            return true;
        };
        self.0.get(i / 8).is_none_or(|b| b >> (i % 8) & 1 != 0)
    }
    /// Number of bytes needed for `clusters` bits.
    pub(super) fn bytes_for(clusters: u32) -> u64 {
        u64::from(clusters).div_ceil(8)
    }
}
