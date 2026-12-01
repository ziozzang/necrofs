use super::{layout::*, superblock::Superblock};
use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use std::collections::BTreeMap;

pub(super) fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

#[derive(Clone, Copy)]
pub(super) struct Group {
    pub number: u64,
    pub inode_table: u64,
    pub inode_bitmap: u64,
    pub block_bitmap: u64,
    flags: u16,
}

pub(super) struct Volume<'a> {
    reader: &'a mut BlockReader,
    pub fs: &'a Superblock,
    overlay: BTreeMap<u64, Vec<u8>>,
    group: Option<Group>,
    bitmap: Option<(u64, Vec<u8>)>,
}

impl<'a> Volume<'a> {
    /// Validate the bitmap geometry and features required for live traversal.
    pub fn new(reader: &'a mut BlockReader, fs: &'a Superblock) -> Result<Self> {
        if fs.needs_recovery {
            return Err(invalid("live inspection requires a clean filesystem"));
        }
        Self::bootstrap(reader, fs)
    }
    /// Open validated base geometry before decoding a possibly active journal.
    pub(super) fn bootstrap(reader: &'a mut BlockReader, fs: &'a Superblock) -> Result<Self> {
        if fs.bigalloc
            || fs.meta_bg
            || fs.external_journal
            || fs.inline_data
            || fs.encrypt
            || fs.incompat & !0x267c6 != 0
        {
            return Err(invalid(
                "live traversal requires a clean, supported Ext layout; see inspect warnings and incompat flags",
            ));
        }
        let bits = fs.block_size * 8; // Validated block size is at most 64 KiB.
        if fs.inodes < 2
            || fs.inodes_per_group == 0
            || fs.inodes_per_group > bits
            || fs.blocks_per_group > bits
            || u64::from(fs.inodes).div_ceil(fs.inodes_per_group.into()) != fs.groups
        {
            return Err(invalid("invalid group bitmap geometry"));
        }
        Ok(Self {
            reader,
            fs,
            overlay: BTreeMap::new(),
            group: None,
            bitmap: None,
        })
    }

    /// Install committed block replacements and discard caches built before replay.
    pub(super) fn install(&mut self, overlay: BTreeMap<u64, Vec<u8>>) {
        self.overlay = overlay;
        self.group = None;
        self.bitmap = None;
    }
    /// Convert a nonzero filesystem block to a bounded byte offset.
    pub fn offset(&self, block: u64) -> Result<u64> {
        if block == 0 || block >= self.fs.block_count {
            return Err(invalid("block pointer outside filesystem"));
        }
        Ok(block * u64::from(self.fs.block_size)) // Entire filesystem fits in reader.length.
    }
    /// Read one mapped block, failing on an invalid address or nonrecoverable I/O.
    pub fn block(&mut self, block: u64) -> Result<Vec<u8>> {
        let at = self.offset(block)?;
        let mut buf = vec![0; self.fs.block_size as usize];
        self.read_at(at, &mut buf)?;
        Ok(buf)
    }
    /// Report whether the reader substituted zeros for an unreadable sector.
    pub fn has_read_errors(&self) -> bool {
        !self.reader.bad_ranges.is_empty()
    }
    /// Read a range within the filesystem boundary, including images with trailing bytes.
    pub fn read_at(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        if at
            .checked_add(out.len() as u64)
            .is_none_or(|end| end > self.fs.block_count * u64::from(self.fs.block_size))
        {
            return Err(invalid("range beyond filesystem"));
        }
        if self.overlay.is_empty() {
            return self.reader.read(at, out);
        }
        let mut pos = at;
        let mut remaining = out;
        let bs = u64::from(self.fs.block_size);
        while !remaining.is_empty() {
            let offset = (pos % bs) as usize;
            let count = remaining.len().min(bs as usize - offset);
            let (chunk, rest) = remaining.split_at_mut(count);
            if let Some(data) = self.overlay.get(&(pos / bs)) {
                chunk.copy_from_slice(
                    data.get(offset..offset + count)
                        .ok_or_else(|| invalid("short overlay block"))?,
                );
            } else {
                self.reader.read(pos, chunk)?;
            }
            pos += count as u64;
            remaining = rest;
        }
        Ok(())
    }
    pub(super) fn group(&mut self, number: u64) -> Result<Group> {
        if let Some(g) = self.group
            && g.number == number
        {
            return Ok(g);
        }
        if number >= self.fs.groups {
            return Err(invalid("group out of range"));
        }
        let table = self.offset(u64::from(self.fs.first_data_block) + 1)?;
        let stride = u64::from(self.fs.descriptor_size);
        let at = number
            .checked_mul(stride)
            .and_then(|o| table.checked_add(o))
            .ok_or_else(|| invalid("group descriptor offset overflow"))?;
        let mut b = vec![0; stride as usize];
        self.read_at(at, &mut b)?;
        let address = |field| -> Result<u64> {
            let high = if stride >= 64 {
                le32(&b, field + BG_HIGH_DELTA)?
            } else {
                0
            };
            Ok((u64::from(high) << 32) | u64::from(le32(&b, field)?))
        };
        let g = Group {
            number,
            inode_table: address(BG_INODE_TABLE)?,
            inode_bitmap: address(BG_INODE_BITMAP)?,
            block_bitmap: address(BG_BLOCK_BITMAP)?,
            flags: le16(&b, BG_FLAGS)?,
        };
        self.group = Some(g);
        Ok(g)
    }
    fn bit(&mut self, bitmap: u64, bit: u64) -> Result<bool> {
        if self.bitmap.as_ref().map(|p| p.0) != Some(bitmap) {
            self.bitmap = Some((bitmap, self.block(bitmap)?));
        }
        let byte = self
            .bitmap
            .as_ref()
            .and_then(|p| p.1.get((bit / 8) as usize))
            .ok_or_else(|| invalid("bitmap offset out of range"))?;
        Ok(byte & (1 << (bit % 8)) != 0)
    }
    /// Read the data bitmap bit for a mapped block. Uninitialized groups are free.
    pub fn block_allocated(&mut self, block: u64) -> Result<bool> {
        self.offset(block)?;
        let index = block
            .checked_sub(self.fs.first_data_block.into())
            .ok_or_else(|| invalid("block precedes data area"))?;
        let per = u64::from(self.fs.blocks_per_group);
        let g = self.group(index / per)?;
        if g.flags & 2 != 0 {
            return Ok(false);
        }
        self.bit(g.block_bitmap, index % per)
    }
    /// Test a validated inode number against its initialized allocation bitmap.
    pub(super) fn inode_free(&mut self, ino: u32) -> Result<bool> {
        if ino == 0 || ino > self.fs.inodes {
            return Err(invalid("inode out of range"));
        }
        let index = ino - 1;
        let g = self.group(u64::from(index / self.fs.inodes_per_group))?;
        Ok(g.flags & 1 == 0
            && !self.bit(g.inode_bitmap, u64::from(index % self.fs.inodes_per_group))?)
    }
    /// Read one allocated inode from its group table, rejecting a dangling live reference.
    pub fn inode(&mut self, ino: u32) -> Result<Vec<u8>> {
        if ino == 0 || ino > self.fs.inodes {
            return Err(invalid("inode out of range"));
        }
        self.inode_record(ino, true)
    }

    /// Read a current inode slot, optionally requiring its allocation bit.
    pub(super) fn inode_record(&mut self, ino: u32, allocated: bool) -> Result<Vec<u8>> {
        if ino == 0 || ino > self.fs.inodes {
            return Err(invalid("inode outside filesystem"));
        }
        let index = ino - 1;
        let local = index % self.fs.inodes_per_group;
        let g = self.group(u64::from(index / self.fs.inodes_per_group))?;
        if allocated && (g.flags & 1 != 0 || !self.bit(g.inode_bitmap, local.into())?) {
            return Err(invalid("live directory references an unallocated inode"));
        }
        let at = self
            .offset(g.inode_table)?
            .checked_add(u64::from(local) * u64::from(self.fs.inode_size))
            .ok_or_else(|| invalid("inode offset overflow"))?;
        let mut b = vec![0; usize::from(self.fs.inode_size)];
        self.read_at(at, &mut b)?;
        Ok(b)
    }
}
