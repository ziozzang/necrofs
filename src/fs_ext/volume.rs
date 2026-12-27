use super::{layout::*, superblock::Superblock};
use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use std::collections::BTreeMap;

pub(crate) fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

#[derive(Clone, Copy)]
pub(crate) struct Group {
    pub number: u64,
    pub inode_table: u64,
    pub inode_bitmap: u64,
    pub block_bitmap: u64,
    pub flags: u16,
}

pub(crate) struct Volume<'a> {
    reader: &'a mut BlockReader,
    pub fs: &'a Superblock,
    overlay: BTreeMap<u64, Vec<u8>>,
    group: Option<Group>,
    bitmap: Option<(u64, Vec<u8>)>,
    /// What was substituted for damaged metadata, for the report.
    notes: Vec<String>,
    /// Groups whose descriptor failed its check. Their allocation state cannot verify a file.
    doubtful: std::collections::BTreeSet<u64>,
    /// A doubtful group was consulted since the flag was last cleared.
    consulted_doubtful: bool,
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
    pub(crate) fn bootstrap(reader: &'a mut BlockReader, fs: &'a Superblock) -> Result<Self> {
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
            notes: Vec::new(),
            doubtful: Default::default(),
            consulted_doubtful: false,
        })
    }

    /// Install committed block replacements and discard caches built before replay.
    pub(crate) fn install(&mut self, overlay: BTreeMap<u64, Vec<u8>>) {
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
        self.reader.impaired()
    }
    /// Forget that a doubtful group was consulted. Call before judging one file.
    pub(super) fn clear_doubt(&mut self) {
        self.consulted_doubtful = false;
    }
    /// Report whether a group with a damaged descriptor was consulted since `clear_doubt`.
    pub(super) fn doubted(&self) -> bool {
        self.consulted_doubtful
    }
    /// Take the notes about substituted metadata collected so far.
    pub(super) fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
    fn descriptor_at(&mut self, table: u64, number: u64) -> Result<Vec<u8>> {
        let stride = u64::from(self.fs.descriptor_size);
        let at = number
            .checked_mul(stride)
            .and_then(|o| self.offset(table).ok()?.checked_add(o))
            .ok_or_else(|| invalid("group descriptor offset overflow"))?;
        let mut b = vec![0; stride as usize];
        self.read_at(at, &mut b)?;
        Ok(b)
    }
    /// Check a descriptor's checksum when the filesystem has one. `None` means there is none.
    fn descriptor_checksum(&self, number: u64, b: &[u8]) -> Result<Option<bool>> {
        let stored = le16(b, BG_CHECKSUM)?;
        let head = b
            .get(..BG_CHECKSUM)
            .ok_or_else(|| invalid("short group descriptor"))?;
        let tail = b.get(BG_CHECKSUM + 2..).unwrap_or_default();
        let group = (number as u32).to_le_bytes(); // Bounded by the validated group count.
        if self.fs.ro_compat & 0x400 != 0 {
            let seed = self
                .fs
                .checksum_seed
                .unwrap_or_else(|| super::kernel_crc32c(u32::MAX, &self.fs.uuid));
            let mut sum = super::kernel_crc32c(seed, &group);
            sum = super::kernel_crc32c(sum, head);
            sum = super::kernel_crc32c(sum, &[0, 0]);
            sum = super::kernel_crc32c(sum, tail);
            return Ok(Some(sum & 0xffff == u32::from(stored)));
        }
        if self.fs.ro_compat & 0x10 != 0 {
            let mut sum = super::kernel_crc16(u16::MAX, &self.fs.uuid);
            sum = super::kernel_crc16(sum, &group);
            sum = super::kernel_crc16(sum, head);
            if self.fs.incompat & 0x80 != 0 {
                sum = super::kernel_crc16(sum, tail);
            }
            return Ok(Some(sum == stored));
        }
        Ok(None)
    }
    fn decode_descriptor(&self, number: u64, b: &[u8]) -> Result<Group> {
        let address = |field| -> Result<u64> {
            let high = if b.len() >= 64 {
                le32(b, field + BG_HIGH_DELTA)?
            } else {
                0
            };
            Ok((u64::from(high) << 32) | u64::from(le32(b, field)?))
        };
        Ok(Group {
            number,
            inode_table: address(BG_INODE_TABLE)?,
            inode_bitmap: address(BG_INODE_BITMAP)?,
            block_bitmap: address(BG_BLOCK_BITMAP)?,
            flags: le16(b, BG_FLAGS)?,
        })
    }
    /// Require the three metadata locations to lie inside the filesystem.
    fn plausible(&self, g: &Group) -> bool {
        let table = (u64::from(self.fs.inodes_per_group) * u64::from(self.fs.inode_size))
            .div_ceil(u64::from(self.fs.block_size));
        let inside = |block: u64, len: u64| {
            block != 0
                && block
                    .checked_add(len)
                    .is_some_and(|end| end <= self.fs.block_count)
        };
        inside(g.block_bitmap, 1) && inside(g.inode_bitmap, 1) && inside(g.inode_table, table)
    }
    /// Report whether a journal copy replaces any block in `start..end`.
    pub(super) fn overlaid(&self, start: u64, end: u64) -> bool {
        self.overlay.range(start..end).next().is_some()
    }
    /// Read source bytes as they are on disk, ignoring the in-memory journal overlay.
    pub(super) fn raw_read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.reader.read(at, out)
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
    pub(crate) fn group(&mut self, number: u64) -> Result<Group> {
        if !self.doubtful.is_empty() && self.doubtful.contains(&number) {
            self.consulted_doubtful = true;
        }
        if let Some(g) = self.group
            && g.number == number
        {
            return Ok(g);
        }
        if number >= self.fs.groups {
            return Err(invalid("group out of range"));
        }
        let primary_table = u64::from(self.fs.first_data_block) + 1;
        let bytes = self.descriptor_at(primary_table, number)?;
        let mut g = self.decode_descriptor(number, &bytes)?;
        let sound = self.descriptor_checksum(number, &bytes)? != Some(false);
        if !(sound && self.plausible(&g)) {
            // Continue from a backup copy of the descriptor table. A backup holds the layout
            // from the last resize, but stale allocation flags. If its locations agree with
            // a plausible primary, only other fields are damaged and the primary stays.
            let plausible = self.plausible(&g);
            let mut replacement = None;
            let per = u64::from(self.fs.blocks_per_group);
            for backup in (1..self.fs.groups).filter(|n| self.fs.has_backup(*n)) {
                let Some(table) = backup
                    .checked_mul(per)
                    .and_then(|n| n.checked_add(primary_table))
                    .filter(|n| *n < self.fs.block_count)
                else {
                    break;
                };
                let Ok(copy) = self.descriptor_at(table, number) else {
                    continue;
                };
                let candidate = self.decode_descriptor(number, &copy)?;
                if self.descriptor_checksum(number, &copy)? != Some(false)
                    && self.plausible(&candidate)
                {
                    replacement = Some((backup, candidate));
                    break;
                }
            }
            self.doubtful.insert(number);
            self.consulted_doubtful = true;
            match replacement {
                Some((_, copy))
                    if plausible
                        && (copy.inode_table, copy.inode_bitmap, copy.block_bitmap)
                            == (g.inode_table, g.inode_bitmap, g.block_bitmap) =>
                {
                    self.notes.push(format!(
                        "GROUP_DESCRIPTOR_CHECKSUM group {number} has a bad checksum; its locations match the backup"
                    ))
                }
                Some((backup, copy)) => {
                    g = copy;
                    self.notes.push(format!(
                        "BACKUP_GROUP_DESCRIPTOR group {number} read from the backup in group {backup}"
                    ));
                }
                // No copy is sound. Go on with what is stored: a location outside the
                // filesystem fails where it is used, and the rest stays readable.
                None => self.notes.push(format!(
                    "GROUP_DESCRIPTOR_CHECKSUM group {number} is damaged and has no valid backup"
                )),
            }
        }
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
    pub(crate) fn inode_free(&mut self, ino: u32) -> Result<bool> {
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
    pub(crate) fn inode_record(&mut self, ino: u32, allocated: bool) -> Result<Vec<u8>> {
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
