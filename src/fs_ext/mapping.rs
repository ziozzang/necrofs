use super::{
    layout::*,
    volume::{Volume, invalid},
};
use crate::error::Result;
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub(crate) struct Run {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    pub unwritten: bool,
}

type Lookup<'a> = dyn Fn(u64) -> Option<&'a [u8]> + 'a;

struct Map<'a, 'b, 'c> {
    history: Option<&'c Lookup<'c>>,
    vol: &'a mut Volume<'b>,
    seen: HashSet<u64>,
    runs: Vec<Run>,
    incomplete: bool,
}

impl Map<'_, '_, '_> {
    fn indirect_block(&mut self, address: u64) -> Result<Vec<u8>> {
        if !self.seen.insert(address) {
            return Err(invalid("cycle or duplicate in block mapping tree"));
        }
        if let Some(lookup) = self.history {
            if let Some(bytes) = lookup(address) {
                return Ok(bytes.to_vec());
            }
            if self.vol.block_allocated(address)? {
                return Err(invalid("historical map block has a current owner"));
            }
        } else if !self.vol.block_allocated(address)? {
            return Err(invalid("unallocated live mapping block"));
        }
        self.vol.block(address)
    }
    fn subtree(&mut self, result: Result<()>) -> Result<()> {
        match result {
            Err(crate::error::Error::Invalid(_)) if self.history.is_some() => {
                self.incomplete = true;
                Ok(())
            }
            other => other,
        }
    }
    fn add(&mut self, logical: u64, physical: u64, length: u64, unwritten: bool) -> Result<()> {
        if length == 0
            || physical == 0
            || physical
                .checked_add(length)
                .is_none_or(|end| end > self.vol.fs.block_count)
            || logical
                .checked_add(length)
                .is_none_or(|end| end > 1u64 << 32)
        {
            return Err(invalid("invalid file block range"));
        }
        if let Some(last) = self.runs.last_mut() {
            let end = last.logical + last.length; // Checked on insertion.
            if logical < end {
                return Err(invalid("overlapping or unordered logical extents"));
            }
            if logical == end
                && physical == last.physical + last.length
                && unwritten == last.unwritten
            {
                last.length += length;
                return Ok(());
            }
        }
        self.runs.push(Run {
            logical,
            physical,
            length,
            unwritten,
        });
        Ok(())
    }

    fn extents(&mut self, node: &[u8], depth: u16, lower: u64, upper: u64) -> Result<()> {
        if depth > 5 || le16(node, EH_MAGIC)? != 0xf30a || le16(node, EH_DEPTH)? != depth {
            return Err(invalid("invalid extent header or child depth"));
        }
        let count = usize::from(le16(node, EH_ENTRIES)?);
        let cap = usize::from(le16(node, EH_MAX)?);
        let entries = node
            .get(EH_BYTES..)
            .ok_or_else(|| invalid("short extent header"))?;
        if count > cap
            || cap == 0
            || cap > entries.len() / EXTENT_BYTES
            || (depth != 0 && count == 0)
        {
            return Err(invalid("invalid extent entry count"));
        }
        let mut iter = entries
            .as_chunks::<EXTENT_BYTES>()
            .0
            .iter()
            .take(count)
            .peekable();
        while let Some(e) = iter.next() {
            let start = u64::from(le32(e, EE_LOGICAL)?);
            let end = match iter.peek() {
                Some(next) => u64::from(le32(&next[..], EE_LOGICAL)?),
                None => upper,
            };
            if start < lower || start >= end || end > upper {
                return Err(invalid("invalid extent index bounds"));
            }
            if depth == 0 {
                let raw = le16(e, EE_LEN)?;
                let unwritten = raw > 32768;
                let length = u64::from(if unwritten { raw - 32768 } else { raw });
                if length > end - start {
                    return Err(invalid("extent crosses its logical range"));
                }
                let address = (u64::from(le16(e, EE_HI)?) << 32) | u64::from(le32(e, EE_LO)?);
                self.add(start, address, length, unwritten)?;
            } else {
                let address = (u64::from(le16(e, EI_HI)?) << 32) | u64::from(le32(e, EI_LO)?);
                let result = self
                    .indirect_block(address)
                    .and_then(|child| self.extents(&child, depth - 1, start, end));
                self.subtree(result)?;
            }
        }
        Ok(())
    }

    fn indirect(&mut self, ptr: u32, depth: u32, logical: u64, limit: u64) -> Result<()> {
        if ptr == 0 || logical >= limit {
            return Ok(());
        }
        if depth == 0 {
            return self.add(logical, ptr.into(), 1, false);
        }
        let block = self.indirect_block(ptr.into())?;
        let stride = u64::from(self.vol.fs.block_size / 4).pow(depth - 1);
        for (i, entry) in block.as_chunks::<4>().0.iter().enumerate() {
            let pos = logical + (i as u64) * stride; // At most three levels of 16,384 pointers each.
            if pos >= limit {
                break;
            }
            let child = self.indirect(le32(entry, 0)?, depth - 1, pos, limit);
            self.subtree(child)?;
        }
        Ok(())
    }
}

/// Read ordered logical-to-physical runs from an extent tree or an indirect block map.
pub(super) fn runs(vol: &mut Volume<'_>, inode: &[u8], size: u64, flags: u32) -> Result<Vec<Run>> {
    Ok(mapped(vol, inode, size, flags, None)?.0)
}

/// Resolve historical mapping nodes at the inode version's transaction.
pub(super) fn mapped<'a>(
    vol: &mut Volume<'_>,
    inode: &[u8],
    size: u64,
    flags: u32,
    history: Option<&'a Lookup<'a>>,
) -> Result<(Vec<Run>, bool)> {
    let root = field::<60>(inode, I_BLOCK)?;
    let count = size.div_ceil(u64::from(vol.fs.block_size));
    if count > 1u64 << 32 {
        return Err(invalid("file exceeds Ext logical block address space"));
    }
    let mut map = Map {
        vol,
        history,
        seen: HashSet::new(),
        runs: Vec::new(),
        incomplete: false,
    };
    if flags & 0x80000 != 0 {
        map.extents(&root, le16(&root, EH_DEPTH)?, 0, 1u64 << 32)?;
    } else {
        let mut logical = 0;
        let fanout = u64::from(map.vol.fs.block_size / 4);
        for (slot, e) in root.as_chunks::<4>().0.iter().enumerate() {
            let depth = slot.saturating_sub(11) as u32;
            let child = map.indirect(le32(e, 0)?, depth, logical, count);
            map.subtree(child)?;
            logical += fanout.pow(depth);
        }
        if logical < count {
            return Err(invalid("file exceeds indirect pointer capacity"));
        }
    }
    Ok((map.runs, map.incomplete))
}

/// Decode a complete exterior extent leaf without trusting an inode or following pointers.
pub(super) fn orphan_leaf(vol: &mut Volume<'_>, bytes: &[u8]) -> Option<Vec<Run>> {
    if usize::from(le16(bytes, EH_MAX).ok()?) != bytes.len().checked_sub(EH_BYTES)? / EXTENT_BYTES
        || le16(bytes, EH_ENTRIES).ok()? == 0
    {
        return None;
    }
    let mut map = Map {
        history: None,
        vol,
        seen: HashSet::new(),
        runs: Vec::new(),
        incomplete: false,
    };
    map.extents(bytes, 0, 0, 1u64 << 32).ok()?;
    Some(map.runs)
}
