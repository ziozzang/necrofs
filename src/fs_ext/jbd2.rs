//! Decode the complete internal JBD2 ring, including checkpointed transactions.
use super::{
    layout::*,
    mapping,
    volume::{Volume, invalid},
};
use crate::error::Result;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub(crate) struct Copy {
    pub fs_block: u64,
    pub jblk: u32,
    pub first_word: u32,
    pub csum_ok: Option<bool>,
    pub class: &'static str,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}
#[derive(Default, Serialize)]
pub(crate) struct Transaction {
    pub seq: u32,
    pub first_jblk: u32,
    pub commit_time: Option<u64>,
    pub committed: bool,
    pub copies: Vec<Copy>,
    pub revoked: Vec<u64>,
    #[serde(skip)]
    pub next_jblk: u32,
}
#[derive(Default, Serialize)]
pub(crate) struct Journal {
    #[serde(skip)]
    pub(crate) map: Vec<mapping::Run>,
    pub first: u32,
    pub start: u32,
    pub sequence: u32,
    pub features: u32,
    pub transactions: Vec<Transaction>,
    pub unattached: Vec<(u32, &'static str)>,
    pub warnings: Vec<String>,
    #[serde(skip)]
    invalid_headers: BTreeSet<(u32, u32)>,
}

// Bound the total decoded copy payload and revoke entries across all transactions.
const MAX_EVIDENCE_BYTES: usize = 256 * 1024 * 1024;

fn charge_evidence(remaining: &mut usize, bytes: usize) -> Result<()> {
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or(crate::error::Error::ResourceLimit(
            "journal evidence exceeds the 256 MiB limit",
        ))?;
    Ok(())
}

struct Ring {
    map: Vec<mapping::Run>,
    first: u32,
    end: u32,
    features: u32,
    seed: u32,
}
pub(crate) fn journal_crc(previous: u32, data: &[u8]) -> u32 {
    super::kernel_crc32c(previous, data)
}
pub(crate) fn valid_control(data: &[u8], offset: usize, seed: u32) -> Result<bool> {
    let expected = be32(data, offset)?;
    let mut bytes = data.to_vec();
    bytes
        .get_mut(offset..offset + 4)
        .ok_or_else(|| invalid("short checksum"))?
        .fill(0);
    Ok(journal_crc(seed, &bytes) == expected)
}
pub(crate) fn physical(map: &[mapping::Run], logical: u32) -> Result<u64> {
    let n = u64::from(logical);
    let i = map.partition_point(|r| r.logical + r.length <= n);
    let r = map
        .get(i)
        .filter(|r| r.logical <= n && !r.unwritten)
        .ok_or_else(|| invalid("hole in journal block map"))?;
    Ok(r.physical + (n - r.logical))
}
struct Tag {
    home: u64,
    flags: u32,
    sum: u32,
}
impl Ring {
    fn next(&self, n: u32) -> u32 {
        if n + 1 == self.end { self.first } else { n + 1 }
    }
    fn block(&self, vol: &mut Volume<'_>, n: u32) -> Result<Vec<u8>> {
        vol.block(physical(&self.map, n)?)
    }
    fn tags(&self, block: &[u8]) -> Result<Vec<Tag>> {
        let v3 = self.features & 16 != 0;
        let wide = self.features & 2 != 0;
        let v2 = self.features & 8 != 0;
        let width = if v3 {
            16
        } else {
            8 + 4 * usize::from(wide) + 2 * usize::from(v2)
        };
        let end = block.len() - 4 * usize::from(v3 || v2);
        let mut tags = Vec::new();
        let mut pos = J_HEADER;
        while pos + width <= end {
            let flags = if v3 {
                be32(block, pos + 4)?
            } else {
                u32::from(be16(block, pos + 6)?)
            };
            if flags & !15 != 0 {
                return Err(invalid("unknown journal tag flags"));
            }
            let hi = if wide { be32(block, pos + 8)? } else { 0 };
            let home = (u64::from(hi) << 32) | u64::from(be32(block, pos)?);
            let sum = if v3 {
                be32(block, pos + 12)?
            } else {
                u32::from(be16(block, pos + 4)?)
            };
            pos += width;
            if flags & 2 == 0 {
                if pos + 16 > end {
                    return Err(invalid("truncated journal tag UUID"));
                }
                pos += 16;
            }
            tags.push(Tag { home, flags, sum });
            if flags & 8 != 0 {
                return Ok(tags);
            }
        }
        Err(invalid("descriptor lacks LAST_TAG"))
    }

    fn transaction(
        &self,
        vol: &mut Volume<'_>,
        start: u32,
        seq: u32,
        claimed: &mut BTreeSet<u32>,
        remaining: &mut usize,
    ) -> Result<Transaction> {
        let mut tx = Transaction {
            seq,
            first_jblk: start,
            ..Default::default()
        };
        let mut pos = start;
        let mut seen = BTreeSet::new();
        let checksummed = self.features & 24 != 0;
        loop {
            if !seen.insert(pos) {
                break;
            }
            let b = self.block(vol, pos)?;
            if be32(&b, 0)? != J_MAGIC || be32(&b, J_SEQ)? != seq {
                break;
            }
            if !claimed.insert(pos) {
                break;
            }
            match be32(&b, J_KIND)? {
                1 => {
                    if checksummed && !valid_control(&b, b.len() - 4, self.seed)? {
                        return Err(invalid("invalid descriptor checksum"));
                    }
                    for tag in self.tags(&b)? {
                        if tag.home >= vol.fs.block_count {
                            return Err(invalid("journal home block outside filesystem"));
                        }
                        pos = self.next(pos);
                        if !seen.insert(pos) {
                            return Err(invalid("descriptor exceeds journal ring"));
                        }
                        let mut data = self.block(vol, pos)?;
                        if be32(&data, 0)? == J_MAGIC || !claimed.insert(pos) {
                            return Err(invalid(
                                "descriptor data slot is a control block or already claimed",
                            ));
                        }
                        charge_evidence(remaining, data.len())?;
                        let ok = checksummed.then(|| {
                            let sum =
                                journal_crc(journal_crc(self.seed, &seq.to_be_bytes()), &data);
                            let mask = if self.features & 16 != 0 {
                                u32::MAX
                            } else {
                                0xffff
                            };
                            sum & mask == tag.sum
                        });
                        // Escape restoration is safe only after claiming a unique slot.
                        if tag.flags & 1 != 0 {
                            data.get_mut(..4)
                                .ok_or_else(|| invalid("short escape"))?
                                .copy_from_slice(&J_MAGIC.to_be_bytes());
                        }
                        tx.copies.push(Copy {
                            fs_block: tag.home,
                            jblk: pos,
                            first_word: be32(&data, 0)?,
                            csum_ok: ok,
                            class: "data",
                            bytes: data,
                        });
                    }
                }
                2 => {
                    tx.committed = !checksummed || valid_control(&b, J_COMMIT_CSUM, self.seed)?;
                    tx.commit_time = Some(u64::from_be_bytes(field(&b, J_COMMIT_TIME)?));
                    tx.next_jblk = self.next(pos);
                    break;
                }
                5 => {
                    if checksummed && !valid_control(&b, b.len() - 4, self.seed)? {
                        return Err(invalid("invalid revoke checksum"));
                    }
                    let end = be32(&b, J_REVOKE_COUNT)? as usize;
                    let list = b
                        .get(16..end)
                        .filter(|_| end <= b.len() - 4 * usize::from(checksummed))
                        .ok_or_else(|| invalid("invalid revoke length"))?;
                    let stride = if self.features & 2 != 0 { 8 } else { 4 };
                    if list.len() % stride != 0 {
                        return Err(invalid("partial revoke entry"));
                    }
                    charge_evidence(remaining, list.len() / stride * size_of::<u64>())?;
                    for item in list.chunks_exact(stride) {
                        tx.revoked.push(if stride == 8 {
                            u64::from_be_bytes(field(item, 0)?)
                        } else {
                            be32(item, 0)?.into()
                        })
                    }
                }
                _ => break,
            }
            pos = self.next(pos);
        }
        Ok(tx)
    }
}

fn locate(
    vol: &mut Volume<'_>,
    warnings: &mut Vec<String>,
    effort: super::Effort,
) -> Result<Vec<mapping::Run>> {
    // The superblock that described the geometry, which may be a backup copy.
    let sb = vol.fs.raw.clone();
    let map_inode = |vol: &mut Volume<'_>, ino: &[u8]| {
        let size = u64::from(le32(ino, I_SIZE_LO)?) | u64::from(le32(ino, I_SIZE_HI)?) << 32;
        let map = mapping::runs(vol, ino, size, le32(ino, I_FLAGS)?)?;
        let header = vol.block(physical(&map, 0)?)?;
        if be32(&header, 0)? != J_MAGIC
            || !matches!(be32(&header, J_KIND)?, 3 | 4)
            || be32(&header, J_BLOCK_SIZE)? != vol.fs.block_size
        {
            return Err(invalid("inode does not map a journal superblock"));
        }
        Ok(map)
    };
    if let Ok(map) = vol
        .inode(le32(&sb, JOURNAL_INO)?)
        .and_then(|b| map_inode(vol, &b))
        && !map.is_empty()
    {
        return Ok(map);
    }
    let mut backup = [0; 128];
    backup[I_BLOCK..I_BLOCK + 60].copy_from_slice(&field::<60>(&sb, JOURNAL_BACKUP)?);
    backup[I_SIZE_LO..I_SIZE_LO + 4].copy_from_slice(&field::<4>(&sb, JOURNAL_BACKUP + 64)?);
    backup[I_SIZE_HI..I_SIZE_HI + 4].copy_from_slice(&field::<4>(&sb, JOURNAL_BACKUP + 60)?);
    if le16(&backup, I_BLOCK)? == 0xf30a {
        backup[I_FLAGS..I_FLAGS + 4].copy_from_slice(&0x80000u32.to_le_bytes())
    }
    if let Ok(map) = map_inode(vol, &backup)
        && !map.is_empty()
    {
        warnings.push("JOURNAL_BACKUP".into());
        return Ok(map);
    }
    if effort == super::Effort::Quick {
        return Err(invalid(
            "quick scan could not locate the journal from its inode or backup. Use a full scan to search for it.",
        ));
    }
    for n in 1..vol.fs.block_count {
        let b = vol.block(n)?;
        if be32(&b, 0)? == J_MAGIC
            && matches!(be32(&b, J_KIND)?, 3 | 4)
            && be32(&b, J_BLOCK_SIZE)? == vol.fs.block_size
        {
            let length = u64::from(be32(&b, J_MAXLEN)?);
            if length >= 2 && length <= vol.fs.block_count - n {
                warnings.push("JOURNAL_LOCATION_INFERRED".into());
                return Ok(vec![mapping::Run {
                    logical: 0,
                    physical: n,
                    length,
                    unwritten: false,
                }]);
            }
        }
    }
    Err(invalid("internal journal not found"))
}

/// Parsed descriptor tag position inside a JBD2 descriptor block, for checksum updates.
pub(crate) struct DescriptorTag {
    pub home: u64,
    pub flags: u32,
    pub sum_off: usize,
    pub sum_width: usize,
}

/// Geometry and checksum seed of a validated internal JBD2 journal ring.
pub(crate) struct RingInfo {
    pub map: Vec<mapping::Run>,
    pub first: u32,
    pub end: u32,
    pub features: u32,
    pub seed: u32,
}

impl RingInfo {
    /// Next logical block index inside the circular `[first, end)` window.
    pub(crate) fn next(&self, n: u32) -> u32 {
        if n + 1 == self.end { self.first } else { n + 1 }
    }
}

/// Locate the internal JBD2 ring and decode its bounds and CRC32C seed.
pub(crate) fn locate_ring(vol: &mut Volume<'_>) -> Result<RingInfo> {
    if vol.fs.compat & 4 == 0 {
        return Err(invalid("filesystem has no journal"));
    }
    let mut warnings = Vec::new();
    let map = locate(vol, &mut warnings, super::Effort::Full)?;
    let sb = vol.block(physical(&map, 0)?)?;
    if be32(&sb, 0)? != J_MAGIC
        || !matches!(be32(&sb, J_KIND)?, 3 | 4)
        || be32(&sb, J_BLOCK_SIZE)? != vol.fs.block_size
    {
        return Err(invalid("invalid journal superblock"));
    }
    let max = be32(&sb, J_MAXLEN)?;
    let first = be32(&sb, J_FIRST)?;
    let features = be32(&sb, J_FEATURES)?;
    if features & !63 != 0 || features & 24 == 24 {
        return Err(invalid("unsupported journal features"));
    }
    let mut end = max;
    if features & 32 != 0 {
        end = max
            .checked_sub(be32(&sb, J_FC_BLOCKS)?)
            .ok_or_else(|| invalid("invalid fast commit region"))?;
    }
    if first == 0 || first >= end {
        return Err(invalid("invalid journal bounds"));
    }
    physical(&map, max - 1)?;
    let uuid = field::<16>(&sb, J_UUID)?;
    Ok(RingInfo {
        map,
        first,
        end,
        features,
        seed: journal_crc(u32::MAX, &uuid),
    })
}

/// Parse descriptor tags with exact byte offsets of each tag's checksum field.
pub(crate) fn descriptor_tags(features: u32, block: &[u8]) -> Result<Vec<DescriptorTag>> {
    let v3 = features & 16 != 0;
    let wide = features & 2 != 0;
    let v2 = features & 8 != 0;
    let width = if v3 {
        16
    } else {
        8 + 4 * usize::from(wide) + 2 * usize::from(v2)
    };
    let end = block
        .len()
        .checked_sub(4 * usize::from(v3 || v2))
        .ok_or_else(|| invalid("short descriptor block"))?;
    let mut tags = Vec::new();
    let mut pos = J_HEADER;
    while pos + width <= end {
        let flags = if v3 {
            be32(block, pos + 4)?
        } else {
            u32::from(be16(block, pos + 6)?)
        };
        if flags & !15 != 0 {
            return Err(invalid("unknown journal tag flags"));
        }
        let hi = if wide { be32(block, pos + 8)? } else { 0 };
        let home = (u64::from(hi) << 32) | u64::from(be32(block, pos)?);
        let (sum_off, sum_width) = if v3 { (pos + 12, 4) } else { (pos + 4, 2) };
        pos += width;
        if flags & 2 == 0 {
            if pos + 16 > end {
                return Err(invalid("truncated journal tag UUID"));
            }
            pos += 16;
        }
        tags.push(DescriptorTag {
            home,
            flags,
            sum_off,
            sum_width,
        });
        if flags & 8 != 0 {
            return Ok(tags);
        }
    }
    Err(invalid("descriptor lacks LAST_TAG"))
}

/// Scan all journal slots, retaining checksum failures as untrusted evidence.
pub(crate) fn scan(
    vol: &mut Volume<'_>,
    effort: super::Effort,
    progress: &crate::progress::Progress,
) -> Result<Journal> {
    if vol.fs.compat & 4 == 0 {
        return Err(invalid("filesystem has no journal"));
    }
    let mut warnings = Vec::new();
    let map = locate(vol, &mut warnings, effort)?;
    let sb = vol.block(physical(&map, 0)?)?;
    if be32(&sb, 0)? != J_MAGIC
        || !matches!(be32(&sb, J_KIND)?, 3 | 4)
        || be32(&sb, J_BLOCK_SIZE)? != vol.fs.block_size
    {
        return Err(invalid("invalid journal superblock"));
    }
    let max = be32(&sb, J_MAXLEN)?;
    let first = be32(&sb, J_FIRST)?;
    let features = be32(&sb, J_FEATURES)?;
    if features & !63 != 0 || features & 24 == 24 {
        return Err(invalid("unsupported journal features"));
    }
    if be32(&sb, J_COMPAT)? != 0 {
        warnings.push("UNSUPPORTED_JOURNAL_COMPAT".into());
    }
    let mut end = max;
    if features & 32 != 0 {
        warnings.push("FAST_COMMIT".into());
        end = max
            .checked_sub(be32(&sb, J_FC_BLOCKS)?)
            .ok_or_else(|| invalid("invalid fast commit region"))?;
    }
    if first == 0 || first >= end {
        return Err(invalid("invalid journal bounds"));
    }
    physical(&map, max - 1)?;
    let uuid = field::<16>(&sb, J_UUID)?;
    if features & 24 != 0 && !valid_control(&sb[..1024], J_SUPER_CSUM, u32::MAX)? {
        return Err(invalid("journal superblock checksum mismatch"));
    }
    let ring = Ring {
        map,
        first,
        end,
        features,
        seed: journal_crc(u32::MAX, &uuid),
    };
    let sequence = be32(&sb, J_SEQUENCE)?;
    let start = be32(&sb, J_START)?;
    let mut heads = BTreeMap::new();
    let mut orphans = BTreeMap::new();
    let mut slots = progress.phase(
        "journal_blocks",
        "Reading journal blocks",
        u64::from(end - first),
    )?;
    // Read the ring front to back in large pieces: one read per contiguous megabyte.
    let block_bytes = vol.fs.block_size as usize;
    let per_read = ((1 << 20) / block_bytes).max(1) as u32;
    let mut pos = first;
    while pos < end {
        let start = physical(&ring.map, pos)?;
        let mut count = 1;
        while pos + count < end
            && count < per_read
            && physical(&ring.map, pos + count)? == start + u64::from(count)
        {
            count += 1;
        }
        let mut piece = vec![0; count as usize * block_bytes];
        let at = vol.offset(start)?;
        vol.read_at(at, &mut piece)?;
        for (i, b) in piece.chunks_exact(block_bytes).enumerate() {
            let pos = pos + i as u32; // Bounded by count.
            if be32(b, 0)? == J_MAGIC && matches!(be32(b, J_KIND)?, 1 | 2 | 5) {
                heads.insert(pos, (be32(b, J_SEQ)?, be32(b, J_KIND)?));
            } else if super::dirent::entries(
                b,
                vol.fs.block_size,
                vol.fs.incompat & 2 != 0,
                vol.fs.inodes,
            )
            .is_ok_and(|v| !v.is_empty())
            {
                orphans.insert(pos, "directory");
            } else if b.chunks_exact(usize::from(vol.fs.inode_size)).any(|i| {
                matches!(le16(i, I_MODE).map(|m| m & 0xf000), Ok(0x4000 | 0x8000))
                    && le16(i, I_LINKS).is_ok_and(|n| n > 0)
            }) {
                orphans.insert(pos, "possible_inode_table");
            }
            slots.advance()?;
        }
        pos += count;
    }
    let mut claimed = BTreeSet::new();
    let mut transactions = Vec::new();
    let mut invalid_headers = BTreeSet::new();
    // Traverse in circular order from the live head (or from a sequence boundary).
    let boundary = if heads.contains_key(&start) {
        start
    } else {
        heads
            .iter()
            .find(|(p, (seq, _))| {
                heads
                    .range(..**p)
                    .next_back()
                    .or_else(|| heads.last_key_value())
                    .is_some_and(|(_, prev)| prev.0 != *seq)
            })
            .map(|(p, _)| *p)
            .or_else(|| {
                heads
                    .iter()
                    .find(|(_, (_, kind))| *kind == 1)
                    .map(|(p, _)| *p)
            })
            .unwrap_or(first)
    };
    let mut remaining = MAX_EVIDENCE_BYTES;
    let mut headers = progress.phase(
        "journal_transaction_headers",
        "Checking journal transaction headers",
        heads.len() as u64,
    )?;
    for (&pos, &(seq, _)) in heads.range(boundary..).chain(heads.range(..boundary)) {
        if claimed.contains(&pos) {
            headers.advance()?;
            continue;
        }
        match ring.transaction(vol, pos, seq, &mut claimed, &mut remaining) {
            Ok(t) => transactions.push(t),
            Err(crate::error::Error::Invalid(s)) => {
                invalid_headers.insert((seq, pos));
                warnings.push(format!("INVALID_TRANSACTION {seq} at {pos}: {s}"))
            }
            Err(e) => return Err(e),
        }
        headers.advance()?;
    }
    transactions.sort_by_key(|t| t.seq.wrapping_sub(sequence) as i32);
    if vol.has_read_errors() {
        warnings.push("BAD_RANGES".into());
    }
    let unattached = orphans
        .into_iter()
        .filter(|(p, _)| !claimed.contains(p))
        .collect();
    Ok(Journal {
        map: ring.map,
        first,
        start,
        sequence,
        features,
        transactions,
        unattached,
        warnings,
        invalid_headers,
    })
}

impl Journal {
    /// Empty history for a clean Ext filesystem explicitly formatted without a journal.
    pub(super) fn absent() -> Self {
        Self {
            warnings: vec!["NO_JOURNAL".into()],
            ..Self::default()
        }
    }

    pub(crate) fn note_read_error(&mut self) {
        if !self.warnings.iter().any(|w| w == "BAD_RANGES") {
            self.warnings.push("BAD_RANGES".into());
        }
    }

    /// Replay only the contiguous, committed active chain; honor revokes across transactions.
    pub(crate) fn overlay(&self, dirty: bool) -> Result<BTreeMap<u64, Vec<u8>>> {
        let mut blocks = BTreeMap::new();
        if !dirty {
            return Ok(blocks);
        }
        if self.features & 32 != 0
            || self.warnings.iter().any(|w| {
                matches!(
                    w.as_str(),
                    "JOURNAL_LOCATION_INFERRED" | "UNSUPPORTED_JOURNAL_COMPAT"
                )
            })
        {
            return Err(invalid(
                "cannot safely replay inferred location or unsupported journal features",
            ));
        }
        if self.start == 0 {
            return Ok(blocks);
        }
        let mut head = self.start;
        let mut seq = self.sequence;
        for _ in 0..=self.transactions.len() {
            if self.invalid_headers.contains(&(seq, head)) {
                return Err(invalid("damaged active journal header"));
            }
            let Some(t) = self
                .transactions
                .iter()
                .find(|t| t.first_jblk == head && t.seq == seq)
            else {
                if head == self.start {
                    return Err(invalid("missing active transaction at journal head"));
                }
                break;
            };
            if !t.committed {
                if t.commit_time.is_some() {
                    return Err(invalid("invalid active commit checksum"));
                }
                break;
            }
            if t.copies.iter().any(|c| c.csum_ok == Some(false)) {
                return Err(invalid("damaged active transaction"));
            }
            for c in &t.copies {
                blocks.insert(c.fs_block, c.bytes.clone());
            }
            // Linux jbd2_journal_test_revoke includes the revoke transaction itself.
            for n in &t.revoked {
                blocks.remove(n);
            }
            head = t.next_jblk;
            seq = seq.wrapping_add(1);
            if head == self.start {
                break;
            }
        }
        Ok(blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn transaction(
        seq: u32,
        first: u32,
        next: u32,
        committed: bool,
        homes: &[u64],
        revoked: &[u64],
    ) -> Transaction {
        Transaction {
            seq,
            first_jblk: first,
            next_jblk: next,
            committed,
            revoked: revoked.to_vec(),
            copies: homes
                .iter()
                .map(|&home| Copy {
                    fs_block: home,
                    jblk: first + 1,
                    first_word: 0,
                    csum_ok: Some(true),
                    class: "data",
                    bytes: seq.to_be_bytes().to_vec(),
                })
                .collect(),
            ..Default::default()
        }
    }
    #[test]
    fn journal_evidence_budget_stops_at_the_last_byte() {
        let mut remaining = 8192;
        charge_evidence(&mut remaining, 4096).unwrap();
        charge_evidence(&mut remaining, 4096).unwrap();
        assert!(matches!(
            charge_evidence(&mut remaining, 1),
            Err(crate::error::Error::ResourceLimit(_))
        ));
        assert_eq!(remaining, 0);
    }

    #[test]
    fn replay_follows_head_sequence_wrap_and_revokes_only_committed_blocks() -> Result<()> {
        let mut j = Journal {
            map: vec![],
            first: 1,
            start: 8,
            sequence: u32::MAX,
            features: 16,
            unattached: vec![],
            warnings: vec![],
            invalid_headers: BTreeSet::new(),
            transactions: vec![
                transaction(91, 2, 4, true, &[10], &[]),
                transaction(u32::MAX, 8, 1, true, &[20, 21], &[]),
                transaction(0, 1, 4, true, &[20, 22], &[20]),
                transaction(1, 4, 7, false, &[23], &[21]),
            ],
        };
        let overlay = j.overlay(true)?;
        assert_eq!(overlay.keys().copied().collect::<Vec<_>>(), vec![21, 22]);
        assert!(j.overlay(false)?.is_empty());
        // A subsequent committed copy is newer than the revoke.
        j.transactions[3] = transaction(1, 4, 7, true, &[20], &[]);
        assert_eq!(
            j.overlay(true)?.get(&20),
            Some(&1u32.to_be_bytes().to_vec())
        );
        j.transactions[1].copies[0].csum_ok = Some(false);
        assert!(j.overlay(true).is_err());
        Ok(())
    }
}
