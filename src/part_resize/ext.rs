//! Pure-Rust offline Ext2/Ext3/Ext4 filesystem resizer (grow and tail-relocating shrink).
//!
//! Built solely from public Linux kernel Ext4 on-disk documentation
//! (`docs.kernel.org/filesystems/ext4/`). Never mounts or modifies files outside the specified
//! partition slice, and verifies cleanliness and space bounds before opening read-write.

use super::types::ResizePlan;
use crate::error::{Error, Result};
use crate::fs_ext::{dirent, kernel_crc32c, layout::*};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

// Additional Ext2/Ext3/Ext4 on-disk offsets (relative to superblock / descriptor / inode).
const SB_R_BLOCKS_LO: usize = 0x08;
const SB_FREE_BLOCKS_LO: usize = 0x0c;
const SB_FREE_INODES: usize = 0x10;
const SB_FIRST_INO: usize = 0x54;
const SB_RESERVED_GDT: usize = 0xce;
const SB_R_BLOCKS_HI: usize = 0x154;
const SB_FREE_BLOCKS_HI: usize = 0x158;
const SB_CHECKSUM_TYPE: usize = 0x175;
const SB_OVERHEAD_BLOCKS: usize = 0x248;
const SB_BACKUP_GROUPS: usize = 0x24c;
const SB_ORPHAN_FILE_INUM: usize = 0x280;
const SB_CHECKSUM: usize = 0x3fc;

const BG_FREE_BLOCKS_LO: usize = 0x0c;
const BG_FREE_INODES_LO: usize = 0x0e;
const BG_USED_DIRS_LO: usize = 0x10;
const BG_BLOCK_BITMAP_CSUM_LO: usize = 0x18;
const BG_INODE_BITMAP_CSUM_LO: usize = 0x1a;
const BG_ITABLE_UNUSED_LO: usize = 0x1c;
const BG_FREE_BLOCKS_HI: usize = 0x2c;
const BG_FREE_INODES_HI: usize = 0x2e;
const BG_USED_DIRS_HI: usize = 0x30;
const BG_ITABLE_UNUSED_HI: usize = 0x32;
const BG_BLOCK_BITMAP_CSUM_HI: usize = 0x38;
const BG_INODE_BITMAP_CSUM_HI: usize = 0x3a;

const I_BLOCKS_LO: usize = 0x1c;
const I_FILE_ACL_LO: usize = 0x68;
const I_BLOCKS_HI: usize = 0x74;
const I_FILE_ACL_HI: usize = 0x76;
const I_CHECKSUM_LO: usize = 0x7c;
const I_CHECKSUM_HI: usize = 0x82;

const EXT4_VALID_FS: u16 = 0x0001;
const EXT4_ERROR_FS: u16 = 0x0002;
const EXT4_ORPHAN_FS: u16 = 0x0004;

const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;
const EXT4_BG_INODE_ZEROED: u16 = 0x0004;

const COMPAT_HAS_JOURNAL: u32 = 0x0004;
const COMPAT_RESIZE_INODE: u32 = 0x0010;
const COMPAT_SPARSE_SUPER2: u32 = 0x0200;
const COMPAT_ORPHAN_FILE: u32 = 0x1000;

const INCOMPAT_COMPRESSION: u32 = 0x0001;
const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_RECOVER: u32 = 0x0004;
const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
const INCOMPAT_META_BG: u32 = 0x0010;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_MMP: u32 = 0x0100;
const INCOMPAT_FLEX_BG: u32 = 0x0200;
const INCOMPAT_EA_INODE: u32 = 0x0400;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
const INCOMPAT_LARGE_DIR: u32 = 0x4000;
const INCOMPAT_INLINE_DATA: u32 = 0x8000;
const INCOMPAT_ENCRYPT: u32 = 0x10000;
const INCOMPAT_CASEFOLD: u32 = 0x20000;

const SUPPORTED_INCOMPAT: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_FLEX_BG
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGE_DIR
    | INCOMPAT_CASEFOLD;

const RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const RO_COMPAT_HUGE_FILE: u32 = 0x0008;
const RO_COMPAT_GDT_CSUM: u32 = 0x0010;
const RO_COMPAT_BIGALLOC: u32 = 0x0200;
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
const RO_COMPAT_REPLICA: u32 = 0x0800;
const RO_COMPAT_VERITY: u32 = 0x8000;
const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x10000;

const EXT4_COMPR_FL: u32 = 0x0000_0004;
const EXT4_INDEX_FL: u32 = 0x0000_1000;
const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

const EXT4_XATTR_MAGIC: u32 = 0xea02_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xf30a;
const MAX_INIT_EXTENT_LEN: u64 = 32768;
const MAX_UNWRITTEN_EXTENT_LEN: u64 = 32767;
const RESIZE_INO: u32 = 7;

fn refuse(code: &str, detail: impl std::fmt::Display) -> Error {
    Error::Invalid(format!("{code}: {detail}"))
}

fn put_le16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put_le32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn crc16(mut crc: u16, data: &[u8]) -> u16 {
    for byte in data {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Read/write wrapper restricted to a single partition region `[base, base + len)`.
struct PartIo {
    file: File,
    base: u64,
    len: u64,
    writable: bool,
}

impl PartIo {
    fn open_read(path: &Path, offset: u64, current_len: u64) -> Result<Self> {
        let file = OpenOptions::new().read(true).open(path)?;
        let total = file.metadata()?.len();
        let end = offset
            .checked_add(current_len)
            .ok_or_else(|| Error::Invalid("partition range overflows u64".into()))?;
        if current_len < SUPER_OFFSET + SUPER_SIZE as u64 || end > total {
            return Err(Error::Invalid(format!(
                "partition of {current_len} bytes at offset {offset} does not fit in {total}-byte image"
            )));
        }
        Ok(Self {
            file,
            base: offset,
            len: current_len,
            writable: false,
        })
    }

    fn open_write(path: &Path, offset: u64, span_len: u64) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let _end = offset
            .checked_add(span_len)
            .ok_or_else(|| Error::Invalid("target partition range overflows u64".into()))?;
        Ok(Self {
            file,
            base: offset,
            len: span_len,
            writable: true,
        })
    }

    fn read_at(&mut self, rel_off: u64, buf: &mut [u8]) -> Result<()> {
        let end = rel_off
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::Invalid("read offset overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("read beyond partition boundary".into()));
        }
        self.file.seek(SeekFrom::Start(self.base + rel_off))?;
        self.file.read_exact(buf)?;
        Ok(())
    }

    fn write_at(&mut self, rel_off: u64, buf: &[u8]) -> Result<()> {
        if !self.writable {
            return Err(Error::Invalid("attempted write on read-only handle".into()));
        }
        let end = rel_off
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::Invalid("write offset overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("write beyond partition boundary".into()));
        }
        self.file.seek(SeekFrom::Start(self.base + rel_off))?;
        self.file.write_all(buf)?;
        Ok(())
    }

    fn read_block(&mut self, block_size: u32, block: u64) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; block_size as usize];
        let off = block
            .checked_mul(u64::from(block_size))
            .ok_or_else(|| Error::Invalid("block byte offset overflow".into()))?;
        self.read_at(off, &mut buf)?;
        Ok(buf)
    }

    fn write_block(&mut self, block_size: u32, block: u64, buf: &[u8]) -> Result<()> {
        let off = block
            .checked_mul(u64::from(block_size))
            .ok_or_else(|| Error::Invalid("block byte offset overflow".into()))?;
        self.write_at(off, buf)
    }

    fn ensure_file_len(&mut self, target_len: u64) -> Result<()> {
        let required = self
            .base
            .checked_add(target_len)
            .ok_or_else(|| Error::Invalid("target end offset overflows u64".into()))?;
        if self.file.metadata()?.len() < required {
            self.file.set_len(required)?;
        }
        Ok(())
    }

    fn sync_all(&self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

#[derive(Clone)]
struct ExtSb {
    raw: [u8; SUPER_SIZE],
    block_size: u32,
    block_count: u64,
    reserved_blocks: u64,
    first_data_block: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inodes: u32,
    groups: u64,
    desc_size: u16,
    inode_size: u16,
    rev_level: u32,
    creator_os: u32,
    first_ino: u32,
    reserved_gdt: u16,
    backup_groups: [u32; 2],
    compat: u32,
    incompat: u32,
    ro_compat: u32,
    uuid: [u8; 16],
    csum_seed: u32,
    journal_ino: u32,
    orphan_file_ino: u32,
    overhead_blocks: u32,
}

struct SbUpdate {
    block_group_nr: u16,
    new_block_count: u64,
    new_inodes_count: u32,
    new_free_blocks: u64,
    new_free_inodes: u32,
    new_r_blocks: u64,
    new_reserved_gdt: u16,
    new_overhead_blocks: u32,
}

type ExtentTreeBuild = ([u8; 60], Vec<(u64, Vec<u8>)>);
type ResizeInodeEdit = (Vec<u8>, BTreeMap<u64, Vec<u8>>);

impl ExtSb {
    fn parse(io: &mut PartIo) -> Result<Self> {
        let mut raw = [0u8; SUPER_SIZE];
        io.read_at(SUPER_OFFSET, &mut raw)?;
        if le16(&raw, MAGIC)? != 0xef53 {
            return Err(Error::Invalid("missing Ext magic at 0x438".into()));
        }
        let compat = le32(&raw, COMPAT)?;
        let incompat = le32(&raw, INCOMPAT)?;
        let ro_compat = le32(&raw, RO_COMPAT)?;
        let state = le16(&raw, STATE)?;

        // Cleanliness checks come before feature checks so dirty images report DIRTY_FILESYSTEM.
        if incompat & INCOMPAT_RECOVER != 0 {
            return Err(refuse("DIRTY_FILESYSTEM", "Ext journal needs recovery"));
        }
        if ro_compat & RO_COMPAT_ORPHAN_PRESENT != 0 {
            return Err(refuse(
                "DIRTY_FILESYSTEM",
                "Ext filesystem has unrecovered orphan inodes",
            ));
        }
        if state & EXT4_VALID_FS == 0 || state & (EXT4_ERROR_FS | EXT4_ORPHAN_FS) != 0 {
            return Err(refuse(
                "DIRTY_FILESYSTEM",
                format!("Ext superblock s_state is not clean ({state:#06x})"),
            ));
        }

        // Unsupported feature gates.
        let ext_journal = incompat & INCOMPAT_JOURNAL_DEV != 0
            || le32(&raw, JOURNAL_DEV)? != 0
            || field::<16>(&raw, JOURNAL_UUID)? != [0; 16];
        if ext_journal {
            return Err(refuse(
                "UNSUPPORTED_FEATURE",
                "external journal devices are not supported",
            ));
        }
        for (cond, name) in [
            (incompat & INCOMPAT_COMPRESSION != 0, "compression"),
            (incompat & INCOMPAT_META_BG != 0, "meta_bg"),
            (incompat & INCOMPAT_MMP != 0, "mmp"),
            (incompat & INCOMPAT_EA_INODE != 0, "ea_inode"),
            (incompat & INCOMPAT_INLINE_DATA != 0, "inline_data"),
            (incompat & INCOMPAT_ENCRYPT != 0, "encrypt"),
            (ro_compat & RO_COMPAT_BIGALLOC != 0, "bigalloc"),
            (ro_compat & RO_COMPAT_REPLICA != 0, "replica"),
            (ro_compat & RO_COMPAT_VERITY != 0, "verity"),
        ] {
            if cond {
                return Err(refuse(
                    "UNSUPPORTED_FEATURE",
                    format!("Ext feature '{name}' is not supported for offline resize"),
                ));
            }
        }
        let unknown_incompat = incompat & !SUPPORTED_INCOMPAT;
        if unknown_incompat != 0 {
            return Err(refuse(
                "UNSUPPORTED_FEATURE",
                format!("unknown Ext incompat flags {unknown_incompat:#x}"),
            ));
        }
        if ro_compat & RO_COMPAT_METADATA_CSUM != 0 && raw[SB_CHECKSUM_TYPE] != 1 {
            return Err(refuse(
                "UNSUPPORTED_FEATURE",
                format!(
                    "unsupported metadata checksum algorithm {}",
                    raw[SB_CHECKSUM_TYPE]
                ),
            ));
        }

        let log_bs = le32(&raw, LOG_BLOCK_SIZE)?;
        if log_bs > 6 {
            return Err(Error::Invalid("invalid Ext block size".into()));
        }
        let block_size = 1024u32 << log_bs;
        let wide = incompat & INCOMPAT_64BIT != 0;
        let block_count = (if wide {
            u64::from(le32(&raw, BLOCKS_HI)?) << 32
        } else {
            0
        }) | u64::from(le32(&raw, BLOCKS_LO)?);
        let reserved_blocks = (if wide {
            u64::from(le32(&raw, SB_R_BLOCKS_HI)?) << 32
        } else {
            0
        }) | u64::from(le32(&raw, SB_R_BLOCKS_LO)?);
        let first_data_block = le32(&raw, FIRST_DATA)?;
        if first_data_block != u32::from(block_size == 1024) {
            return Err(Error::Invalid("invalid Ext first_data_block".into()));
        }
        let blocks_per_group = le32(&raw, BLOCKS_PER_GROUP)?;
        let inodes_per_group = le32(&raw, INODES_PER_GROUP)?;
        let inodes = le32(&raw, INODES)?;
        let rev_level = le32(&raw, REVISION)?;
        if rev_level > 1 {
            return Err(Error::Invalid("unsupported Ext revision level".into()));
        }
        let inode_size = if rev_level == 0 {
            128
        } else {
            le16(&raw, INODE_SIZE)?
        };
        let desc_size = if wide { le16(&raw, DESC_SIZE)? } else { 32 };
        if blocks_per_group == 0
            || inodes_per_group == 0
            || block_count <= u64::from(first_data_block)
            || block_count > io.len / u64::from(block_size)
        {
            return Err(Error::Invalid(
                "invalid Ext block count, group size, or truncated partition".into(),
            ));
        }
        if !(desc_size.is_power_of_two()
            && desc_size <= 1024
            && (!wide || desc_size >= 64)
            && inode_size.is_power_of_two()
            && inode_size >= 128
            && u32::from(inode_size) <= block_size)
        {
            return Err(Error::Invalid(
                "invalid Ext descriptor or inode size".into(),
            ));
        }
        let bits = block_size * 8;
        let groups =
            (block_count - u64::from(first_data_block)).div_ceil(u64::from(blocks_per_group));
        let table_blocks =
            (u64::from(inodes_per_group) * u64::from(inode_size)).div_ceil(u64::from(block_size));
        if inodes < 2
            || inodes_per_group > bits
            || blocks_per_group > bits
            || u64::from(blocks_per_group) < 2 + table_blocks
            || groups > u64::from(u32::MAX)
            || u64::from(inodes).div_ceil(u64::from(inodes_per_group)) != groups
        {
            return Err(Error::Invalid("invalid Ext group metadata geometry".into()));
        }
        let gdt_bytes = groups
            .checked_mul(u64::from(desc_size))
            .ok_or_else(|| Error::Invalid("group descriptor table overflow".into()))?;
        if gdt_bytes.div_ceil(u64::from(block_size)) > block_count - u64::from(first_data_block) - 1
        {
            return Err(Error::Invalid(
                "group descriptor table exceeds filesystem".into(),
            ));
        }

        let uuid = field::<16>(&raw, UUID)?;
        let csum_seed = if incompat & INCOMPAT_CSUM_SEED != 0 {
            le32(&raw, CHECKSUM_SEED)?
        } else {
            kernel_crc32c(u32::MAX, &uuid)
        };
        let first_ino = if rev_level == 0 {
            11
        } else {
            le32(&raw, SB_FIRST_INO)?.max(11)
        };
        let reserved_gdt = if compat & COMPAT_RESIZE_INODE != 0 {
            le16(&raw, SB_RESERVED_GDT)?
        } else {
            0
        };
        let journal_ino = if compat & COMPAT_HAS_JOURNAL != 0 {
            le32(&raw, JOURNAL_INO)?
        } else {
            0
        };
        let orphan_file_ino = if compat & COMPAT_ORPHAN_FILE != 0 {
            le32(&raw, SB_ORPHAN_FILE_INUM)?
        } else {
            0
        };

        Ok(Self {
            raw,
            block_size,
            block_count,
            reserved_blocks,
            first_data_block,
            blocks_per_group,
            inodes_per_group,
            inodes,
            groups,
            desc_size,
            inode_size,
            rev_level,
            creator_os: le32(&raw, CREATOR_OS)?,
            first_ino,
            reserved_gdt,
            backup_groups: [
                le32(&raw, SB_BACKUP_GROUPS)?,
                le32(&raw, SB_BACKUP_GROUPS + 4)?,
            ],
            compat,
            incompat,
            ro_compat,
            uuid,
            csum_seed,
            journal_ino,
            orphan_file_ino,
            overhead_blocks: le32(&raw, SB_OVERHEAD_BLOCKS)?,
        })
    }

    fn filesystem_name(&self) -> &'static str {
        if self.incompat & INCOMPAT_EXTENTS != 0 {
            "ext4"
        } else if self.compat & COMPAT_HAS_JOURNAL != 0 {
            "ext3"
        } else {
            "ext2"
        }
    }

    fn wide(&self) -> bool {
        self.incompat & INCOMPAT_64BIT != 0
    }

    fn has_metadata_csum(&self) -> bool {
        self.ro_compat & RO_COMPAT_METADATA_CSUM != 0
    }

    fn has_gdt_csum(&self) -> bool {
        self.ro_compat & RO_COMPAT_GDT_CSUM != 0
    }

    fn has_filetype(&self) -> bool {
        self.incompat & INCOMPAT_FILETYPE != 0
    }

    fn has_huge_file(&self) -> bool {
        self.ro_compat & RO_COMPAT_HUGE_FILE != 0
    }

    fn has_resize_inode(&self) -> bool {
        self.compat & COMPAT_RESIZE_INODE != 0
    }

    fn has_backup(&self, group: u64) -> bool {
        if group == 0 {
            return true;
        }
        if self.compat & COMPAT_SPARSE_SUPER2 != 0 {
            return self.backup_groups.iter().any(|&g| u64::from(g) == group);
        }
        self.ro_compat & RO_COMPAT_SPARSE_SUPER == 0
            || group == 1
            || [3u64, 5, 7].iter().any(|&base| {
                let mut n = group;
                while n > 1 && n.is_multiple_of(base) {
                    n /= base;
                }
                n == 1
            })
    }

    fn itable_blocks(&self) -> u64 {
        (u64::from(self.inodes_per_group) * u64::from(self.inode_size))
            .div_ceil(u64::from(self.block_size))
    }

    fn gdt_blocks_for(&self, groups: u64) -> u64 {
        (groups * u64::from(self.desc_size)).div_ceil(u64::from(self.block_size))
    }

    fn group_base(&self, group: u64) -> u64 {
        u64::from(self.first_data_block) + group * u64::from(self.blocks_per_group)
    }

    fn group_blocks(&self, total_blocks: u64, group: u64) -> u64 {
        let base = self.group_base(group);
        total_blocks
            .saturating_sub(base)
            .min(u64::from(self.blocks_per_group))
    }

    fn group_of_block(&self, block: u64) -> Result<(u64, u32)> {
        if block < u64::from(self.first_data_block) {
            return Err(Error::Invalid("block precedes first_data_block".into()));
        }
        let rel = block - u64::from(self.first_data_block);
        let per = u64::from(self.blocks_per_group);
        Ok((rel / per, (rel % per) as u32))
    }

    fn file_acl(&self, inode: &[u8]) -> Result<u64> {
        let lo = u64::from(le32(inode, I_FILE_ACL_LO)?);
        let hi = if self.rev_level >= 1 && (self.wide() || self.creator_os == 0) {
            u64::from(le16(inode, I_FILE_ACL_HI)?)
        } else {
            0
        };
        Ok((hi << 32) | lo)
    }

    fn set_file_acl(&self, inode: &mut [u8], val: u64) {
        put_le32(inode, I_FILE_ACL_LO, val as u32);
        if self.rev_level >= 1 && (self.wide() || self.creator_os == 0) {
            put_le16(inode, I_FILE_ACL_HI, (val >> 32) as u16);
        }
    }

    fn i_blocks(&self, inode: &[u8]) -> Result<u64> {
        let lo = u64::from(le32(inode, I_BLOCKS_LO)?);
        let hi = if self.has_huge_file() {
            u64::from(le16(inode, I_BLOCKS_HI)?)
        } else {
            0
        };
        Ok((hi << 32) | lo)
    }

    fn set_i_blocks(&self, inode: &mut [u8], val: u64) -> Result<()> {
        if !self.has_huge_file() && val > u64::from(u32::MAX) {
            return Err(Error::Invalid("inode i_blocks overflows u32".into()));
        }
        put_le32(inode, I_BLOCKS_LO, val as u32);
        if self.has_huge_file() {
            put_le16(inode, I_BLOCKS_HI, (val >> 32) as u16);
        }
        Ok(())
    }

    fn i_blocks_unit(&self, flags: u32) -> u64 {
        if self.has_huge_file() && flags & EXT4_HUGE_FILE_FL != 0 {
            1
        } else {
            u64::from(self.block_size / 512)
        }
    }

    fn max_blocks_limit(&self) -> u64 {
        let cur_gdt = self.gdt_blocks_for(self.groups);
        let max_gdt = cur_gdt.saturating_add(u64::from(self.reserved_gdt));
        let max_groups_gdt = max_gdt
            .saturating_mul(u64::from(self.block_size))
            .checked_div(u64::from(self.desc_size))
            .unwrap_or(self.groups);
        let max_groups_inodes = u64::from(u32::MAX / self.inodes_per_group);
        let max_groups = max_groups_gdt.min(max_groups_inodes).max(self.groups);
        let mut max_blocks = u64::from(self.first_data_block)
            .saturating_add(max_groups.saturating_mul(u64::from(self.blocks_per_group)));
        if !self.wide() {
            max_blocks = max_blocks.min(u64::from(u32::MAX));
        }
        max_blocks.max(self.block_count)
    }

    fn update_inode_csum(&self, ino: u32, inode: &mut [u8]) -> Result<()> {
        if !self.has_metadata_csum() {
            return Ok(());
        }
        let generation = le32(inode, I_GENERATION)?;
        let extra = if inode.len() > I_EXTRA_SIZE {
            usize::from(le16(inode, I_EXTRA_SIZE)?)
        } else {
            0
        };
        let has_hi = inode.len() >= I_CHECKSUM_HI + 2 && I_CHECKSUM_HI + 2 <= I_EXTRA_SIZE + extra;
        let mut sum = kernel_crc32c(self.csum_seed, &ino.to_le_bytes());
        sum = kernel_crc32c(sum, &generation.to_le_bytes());
        sum = kernel_crc32c(sum, &inode[..I_CHECKSUM_LO]);
        sum = kernel_crc32c(sum, &[0, 0]);
        if has_hi {
            sum = kernel_crc32c(sum, &inode[I_CHECKSUM_LO + 2..I_CHECKSUM_HI]);
            sum = kernel_crc32c(sum, &[0, 0]);
            sum = kernel_crc32c(sum, &inode[I_CHECKSUM_HI + 2..]);
            put_le16(inode, I_CHECKSUM_HI, (sum >> 16) as u16);
        } else {
            sum = kernel_crc32c(sum, &inode[I_CHECKSUM_LO + 2..]);
        }
        put_le16(inode, I_CHECKSUM_LO, (sum & 0xffff) as u16);
        Ok(())
    }

    fn update_sb_csum(&self, sb: &mut [u8]) {
        if self.has_metadata_csum() {
            let sum = kernel_crc32c(u32::MAX, &sb[..SB_CHECKSUM]);
            put_le32(sb, SB_CHECKSUM, sum);
        }
    }

    fn update_gd_csum(&self, group_nr: u64, gd: &mut [u8]) {
        let g = (group_nr as u32).to_le_bytes();
        if self.has_metadata_csum() {
            let mut sum = kernel_crc32c(self.csum_seed, &g);
            sum = kernel_crc32c(sum, &gd[..BG_CHECKSUM]);
            sum = kernel_crc32c(sum, &[0, 0]);
            if gd.len() > BG_CHECKSUM + 2 {
                sum = kernel_crc32c(sum, &gd[BG_CHECKSUM + 2..]);
            }
            put_le16(gd, BG_CHECKSUM, (sum & 0xffff) as u16);
        } else if self.has_gdt_csum() {
            let mut sum = crc16(u16::MAX, &self.uuid);
            sum = crc16(sum, &g);
            sum = crc16(sum, &gd[..BG_CHECKSUM]);
            if self.wide() && gd.len() > BG_CHECKSUM + 2 {
                sum = crc16(sum, &gd[BG_CHECKSUM + 2..]);
            }
            put_le16(gd, BG_CHECKSUM, sum);
        }
    }

    fn bitmap_csum(&self, bitmap: &[u8], bits: u32) -> u32 {
        let bytes = bits.div_ceil(8) as usize;
        kernel_crc32c(self.csum_seed, &bitmap[..bytes])
    }

    fn update_dirblock_csum(&self, dir_ino: u32, dir_gen: u32, block: &mut [u8]) {
        if !self.has_metadata_csum() || block.len() < 12 {
            return;
        }
        let tail = block.len() - 12;
        if block[tail..tail + 4] != [0, 0, 0, 0]
            || block[tail + 4..tail + 6] != 12u16.to_le_bytes()
            || block[tail + 7] != 0xde
        {
            return;
        }
        let mut sum = kernel_crc32c(self.csum_seed, &dir_ino.to_le_bytes());
        sum = kernel_crc32c(sum, &dir_gen.to_le_bytes());
        // Ext4 hashes directory entries up to (not including) the 12-byte ext4_dir_entry_tail.
        sum = kernel_crc32c(sum, &block[..tail]);
        let end = block.len();
        block[end - 4..end].copy_from_slice(&sum.to_le_bytes());
    }

    fn update_dx_csum(
        &self,
        dir_ino: u32,
        dir_gen: u32,
        is_root: bool,
        block: &mut [u8],
    ) -> Result<()> {
        if !self.has_metadata_csum() || block.len() < 48 {
            return Ok(());
        }
        let count_off = if is_root { 0x20 } else { 0x08 };
        let limit = usize::from(le16(block, count_off)?);
        let count = usize::from(le16(block, count_off + 2)?);
        let tail = block.len() - 8;
        if count == 0 || count > limit || count_off + count * 8 > tail {
            return Err(Error::Invalid("invalid htree dx_countlimit".into()));
        }
        let mut sum = kernel_crc32c(self.csum_seed, &dir_ino.to_le_bytes());
        sum = kernel_crc32c(sum, &dir_gen.to_le_bytes());
        // Public Ext4 spec: hash htree header (dx_root/dx_node) + active entries + tail with zeroed checksum.
        sum = kernel_crc32c(sum, &block[..count_off + count * 8]);
        sum = kernel_crc32c(sum, &block[tail..tail + 4]);
        sum = kernel_crc32c(sum, &[0, 0, 0, 0]);
        block[tail + 4..tail + 8].copy_from_slice(&sum.to_le_bytes());
        Ok(())
    }

    fn update_extent_block_csum(&self, owner_ino: u32, owner_gen: u32, block: &mut [u8]) {
        if !self.has_metadata_csum() || block.len() < 16 {
            return;
        }
        let end = block.len();
        let mut sum = kernel_crc32c(self.csum_seed, &owner_ino.to_le_bytes());
        sum = kernel_crc32c(sum, &owner_gen.to_le_bytes());
        sum = kernel_crc32c(sum, &block[..end - 4]);
        block[end - 4..end].copy_from_slice(&sum.to_le_bytes());
    }

    fn update_xattr_block_csum(&self, phys_block: u64, block: &mut [u8]) {
        if !self.has_metadata_csum() || block.len() < 0x14 {
            return;
        }
        if le32(block, 0).ok() != Some(EXT4_XATTR_MAGIC) {
            return;
        }
        let mut sum = kernel_crc32c(self.csum_seed, &phys_block.to_le_bytes());
        sum = kernel_crc32c(sum, &block[..0x10]);
        sum = kernel_crc32c(sum, &[0, 0, 0, 0]);
        sum = kernel_crc32c(sum, &block[0x14..]);
        put_le32(block, 0x10, sum);
    }

    fn build_sb_bytes(&self, upd: &SbUpdate) -> [u8; SUPER_SIZE] {
        let mut sb = self.raw;
        put_le32(&mut sb, INODES, upd.new_inodes_count);
        put_le32(&mut sb, BLOCKS_LO, upd.new_block_count as u32);
        put_le32(&mut sb, SB_R_BLOCKS_LO, upd.new_r_blocks as u32);
        put_le32(&mut sb, SB_FREE_BLOCKS_LO, upd.new_free_blocks as u32);
        put_le32(&mut sb, SB_FREE_INODES, upd.new_free_inodes);
        put_le16(&mut sb, BLOCK_GROUP_NR, upd.block_group_nr);
        if self.has_resize_inode() {
            put_le16(&mut sb, SB_RESERVED_GDT, upd.new_reserved_gdt);
        }
        if self.wide() {
            put_le32(&mut sb, BLOCKS_HI, (upd.new_block_count >> 32) as u32);
            put_le32(&mut sb, SB_R_BLOCKS_HI, (upd.new_r_blocks >> 32) as u32);
            put_le32(
                &mut sb,
                SB_FREE_BLOCKS_HI,
                (upd.new_free_blocks >> 32) as u32,
            );
        }
        if upd.new_overhead_blocks != 0 || self.overhead_blocks != 0 {
            put_le32(&mut sb, SB_OVERHEAD_BLOCKS, upd.new_overhead_blocks);
        }
        self.update_sb_csum(&mut sb);
        sb
    }
}

#[derive(Clone)]
struct GroupState {
    number: u64,
    block_bitmap_blk: u64,
    inode_bitmap_blk: u64,
    inode_table_blk: u64,
    free_blocks: u32,
    free_inodes: u32,
    used_dirs: u32,
    itable_unused: u32,
    flags: u16,
    raw: Vec<u8>,
    bb: Vec<u8>,
    ib: Vec<u8>,
    bb_dirty: bool,
    ib_dirty: bool,
    zero_itable_on_write: bool,
}

impl GroupState {
    fn load(io: &mut PartIo, sb: &ExtSb, number: u64) -> Result<Self> {
        let gdt_start = (u64::from(sb.first_data_block) + 1) * u64::from(sb.block_size);
        let stride = usize::from(sb.desc_size);
        let mut raw = vec![0u8; stride];
        io.read_at(gdt_start + number * stride as u64, &mut raw)?;

        let addr = |off: usize| -> Result<u64> {
            let hi = if stride >= 64 {
                u64::from(le32(&raw, off + BG_HIGH_DELTA)?) << 32
            } else {
                0
            };
            Ok(hi | u64::from(le32(&raw, off)?))
        };
        let count = |lo: usize, hi: usize| -> Result<u32> {
            let h = if stride >= 64 {
                u32::from(le16(&raw, hi)?) << 16
            } else {
                0
            };
            Ok(h | u32::from(le16(&raw, lo)?))
        };

        let block_bitmap_blk = addr(BG_BLOCK_BITMAP)?;
        let inode_bitmap_blk = addr(BG_INODE_BITMAP)?;
        let inode_table_blk = addr(BG_INODE_TABLE)?;
        let flags = le16(&raw, BG_FLAGS)?;
        let bs = sb.block_size as usize;

        let bb = if flags & EXT4_BG_BLOCK_UNINIT != 0 {
            let mut b = vec![0u8; bs];
            let g_blocks = sb.group_blocks(sb.block_count, number);
            pad_bitmap(&mut b, g_blocks as usize);
            b
        } else {
            io.read_block(sb.block_size, block_bitmap_blk)?
        };

        let ib = if flags & EXT4_BG_INODE_UNINIT != 0 {
            let mut b = vec![0u8; bs];
            pad_bitmap(&mut b, sb.inodes_per_group as usize);
            b
        } else {
            io.read_block(sb.block_size, inode_bitmap_blk)?
        };

        Ok(Self {
            number,
            block_bitmap_blk,
            inode_bitmap_blk,
            inode_table_blk,
            free_blocks: count(BG_FREE_BLOCKS_LO, BG_FREE_BLOCKS_HI)?,
            free_inodes: count(BG_FREE_INODES_LO, BG_FREE_INODES_HI)?,
            used_dirs: count(BG_USED_DIRS_LO, BG_USED_DIRS_HI)?,
            itable_unused: count(BG_ITABLE_UNUSED_LO, BG_ITABLE_UNUSED_HI)?,
            flags,
            raw,
            bb,
            ib,
            bb_dirty: false,
            ib_dirty: false,
            zero_itable_on_write: false,
        })
    }

    fn encode_desc(&mut self, sb: &ExtSb) -> &[u8] {
        let put_addr = |buf: &mut [u8], off: usize, val: u64| {
            put_le32(buf, off, val as u32);
            if buf.len() >= 64 {
                put_le32(buf, off + BG_HIGH_DELTA, (val >> 32) as u32);
            }
        };
        let put_cnt = |buf: &mut [u8], lo: usize, hi: usize, val: u32| {
            put_le16(buf, lo, val as u16);
            if buf.len() >= 64 {
                put_le16(buf, hi, (val >> 16) as u16);
            }
        };
        put_addr(&mut self.raw, BG_BLOCK_BITMAP, self.block_bitmap_blk);
        put_addr(&mut self.raw, BG_INODE_BITMAP, self.inode_bitmap_blk);
        put_addr(&mut self.raw, BG_INODE_TABLE, self.inode_table_blk);
        put_cnt(
            &mut self.raw,
            BG_FREE_BLOCKS_LO,
            BG_FREE_BLOCKS_HI,
            self.free_blocks,
        );
        put_cnt(
            &mut self.raw,
            BG_FREE_INODES_LO,
            BG_FREE_INODES_HI,
            self.free_inodes,
        );
        put_cnt(
            &mut self.raw,
            BG_USED_DIRS_LO,
            BG_USED_DIRS_HI,
            self.used_dirs,
        );
        put_cnt(
            &mut self.raw,
            BG_ITABLE_UNUSED_LO,
            BG_ITABLE_UNUSED_HI,
            self.itable_unused,
        );
        put_le16(&mut self.raw, BG_FLAGS, self.flags);

        if sb.has_metadata_csum() {
            let bb_sum = if self.flags & EXT4_BG_BLOCK_UNINIT != 0 {
                0
            } else {
                sb.bitmap_csum(&self.bb, sb.blocks_per_group)
            };
            put_le16(&mut self.raw, BG_BLOCK_BITMAP_CSUM_LO, bb_sum as u16);
            if self.raw.len() >= 64 {
                put_le16(
                    &mut self.raw,
                    BG_BLOCK_BITMAP_CSUM_HI,
                    (bb_sum >> 16) as u16,
                );
            }
            let ib_sum = if self.flags & EXT4_BG_INODE_UNINIT != 0 {
                0
            } else {
                sb.bitmap_csum(&self.ib, sb.inodes_per_group)
            };
            put_le16(&mut self.raw, BG_INODE_BITMAP_CSUM_LO, ib_sum as u16);
            if self.raw.len() >= 64 {
                put_le16(
                    &mut self.raw,
                    BG_INODE_BITMAP_CSUM_HI,
                    (ib_sum >> 16) as u16,
                );
            }
        }
        sb.update_gd_csum(self.number, &mut self.raw);
        &self.raw
    }
}

fn get_bit(bitmap: &[u8], idx: usize) -> bool {
    (bitmap[idx / 8] & (1 << (idx % 8))) != 0
}

fn set_bit(bitmap: &mut [u8], idx: usize, val: bool) {
    let mask = 1u8 << (idx % 8);
    if val {
        bitmap[idx / 8] |= mask;
    } else {
        bitmap[idx / 8] &= !mask;
    }
}

fn pad_bitmap(bitmap: &mut [u8], valid_bits: usize) {
    let total_bits = bitmap.len() * 8;
    for idx in valid_bits..total_bits {
        set_bit(bitmap, idx, true);
    }
}

/// Mark all metadata blocks owned by surviving groups inside a newly-initialized `BLOCK_UNINIT`
/// group's bitmap so we never allocate over metadata.
fn mark_group_metadata(
    groups: &mut [GroupState],
    sb: &ExtSb,
    target_g: usize,
    old_gdt_blocks: u64,
) {
    let base = sb.group_base(target_g as u64);
    let grp_len = sb.group_blocks(sb.block_count, target_g as u64);
    let end = base + grp_len;
    let itable_len = sb.itable_blocks();
    let meta_refs: Vec<u64> = groups
        .iter()
        .flat_map(|g| {
            [g.block_bitmap_blk, g.inode_bitmap_blk]
                .into_iter()
                .chain(g.inode_table_blk..g.inode_table_blk + itable_len)
        })
        .collect();
    let mut mark_if_inside = |blk: u64| {
        if blk >= base && blk < end {
            set_bit(&mut groups[target_g].bb, (blk - base) as usize, true);
        }
    };
    if sb.has_backup(target_g as u64) {
        let meta = 1 + old_gdt_blocks + u64::from(sb.reserved_gdt);
        for b in base..base + meta {
            mark_if_inside(b);
        }
    }
    for b in meta_refs {
        mark_if_inside(b);
    }
}

struct BlockAllocator {
    cur_g: usize,
    cur_bit: usize,
    new_groups: usize,
    new_block_count: u64,
}

impl BlockAllocator {
    fn new(new_groups: usize, new_block_count: u64) -> Self {
        Self {
            cur_g: 0,
            cur_bit: 0,
            new_groups,
            new_block_count,
        }
    }

    fn alloc(&mut self, groups: &mut [GroupState], sb: &ExtSb, old_gdt_blocks: u64) -> Result<u64> {
        for pass in 0..2 {
            let start_g = if pass == 0 { self.cur_g } else { 0 };
            for g in start_g..self.new_groups {
                if groups[g].flags & EXT4_BG_BLOCK_UNINIT != 0 {
                    groups[g].flags &= !EXT4_BG_BLOCK_UNINIT;
                    groups[g].bb_dirty = true;
                    mark_group_metadata(groups, sb, g, old_gdt_blocks);
                }
                let limit = sb.group_blocks(self.new_block_count, g as u64) as usize;
                let start_bit = if pass == 0 && g == self.cur_g {
                    self.cur_bit
                } else {
                    0
                };
                for bit in start_bit..limit {
                    if !get_bit(&groups[g].bb, bit) {
                        set_bit(&mut groups[g].bb, bit, true);
                        groups[g].bb_dirty = true;
                        self.cur_g = g;
                        self.cur_bit = bit + 1;
                        return Ok(sb.group_base(g as u64) + bit as u64);
                    }
                }
            }
        }
        Err(refuse(
            "INSUFFICIENT_SPACE",
            "not enough free blocks in surviving block groups to relocate tail data",
        ))
    }
}

#[derive(Clone, Debug)]
struct ExtRun {
    logical: u64,
    physical: u64,
    length: u64,
    unwritten: bool,
}

enum BlockTree {
    Extents {
        runs: Vec<ExtRun>,
        meta_blocks: Vec<u64>,
        #[allow(dead_code)]
        depth: u16,
    },
    Indirect {
        root_ptrs: [u32; 15],
        /// Map from indirect block physical address -> contents (for reading & patching).
        ind_blocks: BTreeMap<u64, Vec<u8>>,
        /// Ordered `(logical_block, physical_block)` for every data block.
        data_blocks: Vec<u64>,
    },
    None,
}

struct InodeInfo {
    old_ino: u32,
    new_ino: u32,
    mode: u16,
    flags: u32,
    generation: u32,
    size: u64,
    file_acl: u64,
    raw: Vec<u8>,
    tree: BlockTree,
    dirty: bool,
}

impl InodeInfo {
    fn is_dir(&self) -> bool {
        self.mode & 0xf000 == 0x4000
    }
    fn is_reg(&self) -> bool {
        self.mode & 0xf000 == 0x8000
    }
    fn is_symlink(&self) -> bool {
        self.mode & 0xf000 == 0xa000
    }
}

fn read_inode_raw(io: &mut PartIo, sb: &ExtSb, groups: &[GroupState], ino: u32) -> Result<Vec<u8>> {
    let idx = ino - 1;
    let g = (idx / sb.inodes_per_group) as usize;
    let local = idx % sb.inodes_per_group;
    let byte_off = groups[g]
        .inode_table_blk
        .checked_mul(u64::from(sb.block_size))
        .and_then(|o| o.checked_add(u64::from(local) * u64::from(sb.inode_size)))
        .ok_or_else(|| Error::Invalid("inode byte offset overflow".into()))?;
    let mut raw = vec![0u8; usize::from(sb.inode_size)];
    io.read_at(byte_off, &mut raw)?;
    Ok(raw)
}

fn walk_extent_node(
    io: &mut PartIo,
    sb: &ExtSb,
    node: &[u8],
    depth: u16,
    seen: &mut HashSet<u64>,
    runs: &mut Vec<ExtRun>,
    meta_blocks: &mut Vec<u64>,
) -> Result<()> {
    if depth > 5 || le16(node, EH_MAGIC)? != EXT4_EXTENT_MAGIC || le16(node, EH_DEPTH)? != depth {
        return Err(Error::Invalid("invalid extent header or depth".into()));
    }
    let count = usize::from(le16(node, EH_ENTRIES)?);
    let cap = usize::from(le16(node, EH_MAX)?);
    let entries = node
        .get(EH_BYTES..)
        .ok_or_else(|| Error::Invalid("short extent node".into()))?;
    if count > cap || cap == 0 || cap > entries.len() / EXTENT_BYTES || (depth != 0 && count == 0) {
        return Err(Error::Invalid("invalid extent entry count".into()));
    }
    for e in entries.as_chunks::<EXTENT_BYTES>().0.iter().take(count) {
        let logical = u64::from(le32(e, EE_LOGICAL)?);
        if depth == 0 {
            let raw_len = le16(e, EE_LEN)?;
            let unwritten = raw_len > 32768;
            let length = u64::from(if unwritten { raw_len - 32768 } else { raw_len });
            let physical = (u64::from(le16(e, EE_HI)?) << 32) | u64::from(le32(e, EE_LO)?);
            if length == 0 || physical == 0 || physical + length > sb.block_count {
                return Err(Error::Invalid("invalid extent range".into()));
            }
            runs.push(ExtRun {
                logical,
                physical,
                length,
                unwritten,
            });
        } else {
            let child_blk = (u64::from(le16(e, EI_HI)?) << 32) | u64::from(le32(e, EI_LO)?);
            if child_blk == 0 || child_blk >= sb.block_count || !seen.insert(child_blk) {
                return Err(Error::Invalid(
                    "invalid or cyclic extent index block".into(),
                ));
            }
            meta_blocks.push(child_blk);
            let child = io.read_block(sb.block_size, child_blk)?;
            walk_extent_node(io, sb, &child, depth - 1, seen, runs, meta_blocks)?;
        }
    }
    Ok(())
}

fn walk_indirect_ptr(
    io: &mut PartIo,
    sb: &ExtSb,
    ptr: u32,
    depth: u32,
    seen: &mut HashSet<u64>,
    ind_blocks: &mut BTreeMap<u64, Vec<u8>>,
    data_blocks: &mut Vec<u64>,
) -> Result<()> {
    if ptr == 0 {
        return Ok(());
    }
    let addr = u64::from(ptr);
    if addr >= sb.block_count {
        return Err(Error::Invalid("indirect block pointer out of range".into()));
    }
    if depth == 0 {
        data_blocks.push(addr);
        return Ok(());
    }
    if !seen.insert(addr) {
        return Err(Error::Invalid("cyclic indirect block tree".into()));
    }
    let buf = io.read_block(sb.block_size, addr)?;
    for chunk in buf.as_chunks::<4>().0 {
        let child = u32::from_le_bytes(*chunk);
        walk_indirect_ptr(io, sb, child, depth - 1, seen, ind_blocks, data_blocks)?;
    }
    ind_blocks.insert(addr, buf);
    Ok(())
}

fn parse_block_tree(
    io: &mut PartIo,
    sb: &ExtSb,
    raw: &[u8],
    mode: u16,
    flags: u32,
    size: u64,
) -> Result<BlockTree> {
    let kind = mode & 0xf000;
    let is_reg_or_dir = kind == 0x8000 || kind == 0x4000;
    let is_slow_symlink =
        kind == 0xa000 && (flags & EXT4_EXTENTS_FL != 0 || sb.i_blocks(raw)? > 0 || size > 60);
    if !is_reg_or_dir && !is_slow_symlink {
        return Ok(BlockTree::None);
    }
    let root = field::<60>(raw, I_BLOCK)?;
    if flags & EXT4_EXTENTS_FL != 0 {
        let depth = le16(&root, EH_DEPTH)?;
        let mut seen = HashSet::new();
        let mut runs = Vec::new();
        let mut meta_blocks = Vec::new();
        walk_extent_node(io, sb, &root, depth, &mut seen, &mut runs, &mut meta_blocks)?;
        Ok(BlockTree::Extents {
            runs,
            meta_blocks,
            depth,
        })
    } else {
        let mut root_ptrs = [0u32; 15];
        for (i, chunk) in root.as_chunks::<4>().0.iter().enumerate() {
            root_ptrs[i] = u32::from_le_bytes(*chunk);
        }
        let mut seen = HashSet::new();
        let mut ind_blocks = BTreeMap::new();
        let mut data_blocks = Vec::new();
        for (slot, &ptr) in root_ptrs.iter().enumerate() {
            let depth = slot.saturating_sub(11) as u32;
            walk_indirect_ptr(
                io,
                sb,
                ptr,
                depth,
                &mut seen,
                &mut ind_blocks,
                &mut data_blocks,
            )?;
        }
        Ok(BlockTree::Indirect {
            root_ptrs,
            ind_blocks,
            data_blocks,
        })
    }
}

/// Coalesce adjacent compatible extent runs and respect Ext4 maximum single-extent length.
fn coalesce_runs(runs: Vec<ExtRun>) -> Vec<ExtRun> {
    let mut out: Vec<ExtRun> = Vec::new();
    for r in runs {
        let max_len = if r.unwritten {
            MAX_UNWRITTEN_EXTENT_LEN
        } else {
            MAX_INIT_EXTENT_LEN
        };
        let mut rem_log = r.logical;
        let mut rem_phys = r.physical;
        let mut rem_len = r.length;
        while rem_len > 0 {
            if let Some(last) = out.last_mut()
                && last.unwritten == r.unwritten
                && last.logical + last.length == rem_log
                && last.physical + last.length == rem_phys
                && last.length < max_len
            {
                let take = rem_len.min(max_len - last.length);
                last.length += take;
                rem_log += take;
                rem_phys += take;
                rem_len -= take;
                continue;
            }
            let take = rem_len.min(max_len);
            out.push(ExtRun {
                logical: rem_log,
                physical: rem_phys,
                length: take,
                unwritten: r.unwritten,
            });
            rem_log += take;
            rem_phys += take;
            rem_len -= take;
        }
    }
    out
}

fn encode_extent_header(buf: &mut [u8], entries: u16, max: u16, depth: u16) {
    put_le16(buf, EH_MAGIC, EXT4_EXTENT_MAGIC);
    put_le16(buf, EH_ENTRIES, entries);
    put_le16(buf, EH_MAX, max);
    put_le16(buf, EH_DEPTH, depth);
    put_le32(buf, 8, 0); // eh_generation
}

fn encode_leaf_extent(buf: &mut [u8], r: &ExtRun) {
    put_le32(buf, EE_LOGICAL, r.logical as u32);
    let raw_len = if r.unwritten {
        (r.length as u16) + 32768
    } else {
        r.length as u16
    };
    put_le16(buf, EE_LEN, raw_len);
    put_le16(buf, EE_HI, (r.physical >> 32) as u16);
    put_le32(buf, EE_LO, r.physical as u32);
}

fn encode_index_extent(buf: &mut [u8], first_logical: u64, child_blk: u64) {
    put_le32(buf, EE_LOGICAL, first_logical as u32);
    put_le32(buf, EI_LO, child_blk as u32);
    put_le16(buf, EI_HI, (child_blk >> 32) as u16);
    put_le16(buf, 10, 0); // ei_unused
}

/// Build an Ext4 extent tree from coalesced runs, allocating any needed external index/leaf blocks.
/// Returns `(new_i_block_60, new_external_blocks)`.
fn build_extent_tree(
    runs: &[ExtRun],
    sb: &ExtSb,
    owner_ino: u32,
    owner_gen: u32,
    alloc: &mut BlockAllocator,
    groups: &mut [GroupState],
    old_gdt_blocks: u64,
) -> Result<ExtentTreeBuild> {
    let mut root = [0u8; 60];
    if runs.len() <= 4 {
        encode_extent_header(&mut root, runs.len() as u16, 4, 0);
        for (i, r) in runs.iter().enumerate() {
            let off = EH_BYTES + i * EXTENT_BYTES;
            encode_leaf_extent(&mut root[off..off + EXTENT_BYTES], r);
        }
        return Ok((root, Vec::new()));
    }

    let bs = sb.block_size as usize;
    let block_cap = (bs - EH_BYTES - 4) / EXTENT_BYTES;
    let mut external: Vec<(u64, Vec<u8>)> = Vec::new();

    // Level 0: external leaf blocks.
    let mut level_nodes: Vec<(u64, u64)> = Vec::new(); // (first_logical, physical_block)
    for chunk in runs.chunks(block_cap) {
        let blk = alloc.alloc(groups, sb, old_gdt_blocks)?;
        let mut buf = vec![0u8; bs];
        encode_extent_header(&mut buf, chunk.len() as u16, block_cap as u16, 0);
        for (i, r) in chunk.iter().enumerate() {
            let off = EH_BYTES + i * EXTENT_BYTES;
            encode_leaf_extent(&mut buf[off..off + EXTENT_BYTES], r);
        }
        sb.update_extent_block_csum(owner_ino, owner_gen, &mut buf);
        level_nodes.push((chunk[0].logical, blk));
        external.push((blk, buf));
    }

    let mut depth: u16 = 1;
    while level_nodes.len() > 4 {
        if depth >= 5 {
            return Err(Error::Invalid(
                "extent tree depth exceeds Ext4 limit".into(),
            ));
        }
        let mut next_level = Vec::new();
        for chunk in level_nodes.chunks(block_cap) {
            let blk = alloc.alloc(groups, sb, old_gdt_blocks)?;
            let mut buf = vec![0u8; bs];
            encode_extent_header(&mut buf, chunk.len() as u16, block_cap as u16, depth);
            for (i, &(first_log, child_blk)) in chunk.iter().enumerate() {
                let off = EH_BYTES + i * EXTENT_BYTES;
                encode_index_extent(&mut buf[off..off + EXTENT_BYTES], first_log, child_blk);
            }
            sb.update_extent_block_csum(owner_ino, owner_gen, &mut buf);
            next_level.push((chunk[0].0, blk));
            external.push((blk, buf));
        }
        level_nodes = next_level;
        depth += 1;
    }

    encode_extent_header(&mut root, level_nodes.len() as u16, 4, depth);
    for (i, &(first_log, child_blk)) in level_nodes.iter().enumerate() {
        let off = EH_BYTES + i * EXTENT_BYTES;
        encode_index_extent(&mut root[off..off + EXTENT_BYTES], first_log, child_blk);
    }
    Ok((root, external))
}

fn is_htree_root(bytes: &[u8]) -> bool {
    bytes.get(DX_INFO_LENGTH) == Some(&8)
        && bytes.get(DX_RESERVED..DX_RESERVED + 4) == Some(&[0; 4])
        && bytes.get(DE_NAME..DE_NAME + 1) == Some(b".")
        && bytes.get(DX_DOTDOT_NAME..DX_DOTDOT_NAME + 2) == Some(b"..")
        && le16(bytes, DE_RECORD).ok() == Some(12)
}

fn is_htree_interior(bytes: &[u8]) -> bool {
    le32(bytes, DE_INODE).ok() == Some(0)
        && le16(bytes, DE_RECORD).ok().is_some_and(|raw| {
            let len = if bytes.len() == 65536 && raw == u16::MAX {
                65536
            } else {
                usize::from(raw)
            };
            len == bytes.len()
        })
        && bytes.get(DE_NAME_LEN) == Some(&0)
        && bytes.get(DE_FILE_TYPE) == Some(&0)
}

/// Build a best-effort path map from root inode 2 for human-readable `affected_files`.
fn build_path_map(io: &mut PartIo, sb: &ExtSb, groups: &[GroupState]) -> HashMap<u32, String> {
    let mut paths = HashMap::new();
    let mut queue = VecDeque::from([(2u32, String::from("/"))]);
    let mut seen_dirs = HashSet::new();
    let bs = sb.block_size;
    let typed = sb.has_filetype();
    while let Some((ino, path)) = queue.pop_front() {
        paths.entry(ino).or_insert_with(|| path.clone());
        if ino == 0 || ino > sb.inodes {
            continue;
        }
        let Ok(raw) = read_inode_raw(io, sb, groups, ino) else {
            continue;
        };
        let Ok(mode) = le16(&raw, I_MODE) else {
            continue;
        };
        if mode & 0xf000 != 0x4000 || !seen_dirs.insert(ino) {
            continue;
        }
        let flags = le32(&raw, I_FLAGS).unwrap_or(0);
        let size = (u64::from(le32(&raw, I_SIZE_HI).unwrap_or(0)) << 32)
            | u64::from(le32(&raw, I_SIZE_LO).unwrap_or(0));
        let Ok(tree) = parse_block_tree(io, sb, &raw, mode, flags, size) else {
            continue;
        };
        let max_blocks = size / u64::from(bs);
        let dir_blocks: Vec<u64> = match tree {
            BlockTree::Extents { runs, .. } => runs
                .into_iter()
                .filter(|r| !r.unwritten)
                .flat_map(|r| {
                    let take = r.length.min(max_blocks.saturating_sub(r.logical));
                    (0..take).map(move |i| r.physical + i)
                })
                .collect(),
            BlockTree::Indirect { data_blocks, .. } => {
                data_blocks.into_iter().take(max_blocks as usize).collect()
            }
            BlockTree::None => Vec::new(),
        };
        let prefix = path.trim_end_matches('/');
        for pblk in dir_blocks {
            let Ok(buf) = io.read_block(bs, pblk) else {
                continue;
            };
            if let Ok(entries) = dirent::typed_entries(&buf, bs, typed, sb.inodes) {
                for (child, name, _) in entries {
                    let child_path = format!("{prefix}/{name}");
                    paths.entry(child).or_insert_with(|| child_path.clone());
                    queue.push_back((child, child_path));
                }
            }
        }
    }
    paths
}

/// Collect all physical data and mapping blocks of a special metadata inode (journal / orphan).
fn collect_special_inode_blocks(
    io: &mut PartIo,
    sb: &ExtSb,
    groups: &[GroupState],
    ino: u32,
) -> Result<BTreeSet<u64>> {
    let mut set = BTreeSet::new();
    if ino == 0 || ino > sb.inodes {
        return Ok(set);
    }
    let idx = ino - 1;
    let g = (idx / sb.inodes_per_group) as usize;
    let local = (idx % sb.inodes_per_group) as usize;
    if groups[g].flags & EXT4_BG_INODE_UNINIT != 0 || !get_bit(&groups[g].ib, local) {
        return Ok(set);
    }
    let raw = read_inode_raw(io, sb, groups, ino)?;
    let mode = le16(&raw, I_MODE)?;
    let flags = le32(&raw, I_FLAGS)?;
    let size = (u64::from(le32(&raw, I_SIZE_HI)?) << 32) | u64::from(le32(&raw, I_SIZE_LO)?);
    let tree = parse_block_tree(io, sb, &raw, mode, flags, size)?;
    match tree {
        BlockTree::Extents {
            runs, meta_blocks, ..
        } => {
            for r in runs {
                for b in r.physical..r.physical + r.length {
                    set.insert(b);
                }
            }
            set.extend(meta_blocks);
        }
        BlockTree::Indirect {
            ind_blocks,
            data_blocks,
            ..
        } => {
            set.extend(ind_blocks.keys().copied());
            set.extend(data_blocks);
        }
        BlockTree::None => {}
    }
    Ok(set)
}

/// Check that an internal JBD2 journal has `s_start == 0` (cleanly checkpointed).
fn check_journal_clean(io: &mut PartIo, sb: &ExtSb, groups: &[GroupState]) -> Result<()> {
    if sb.journal_ino == 0 || sb.journal_ino > sb.inodes {
        return Ok(());
    }
    let raw = read_inode_raw(io, sb, groups, sb.journal_ino)?;
    let mode = le16(&raw, I_MODE)?;
    let flags = le32(&raw, I_FLAGS)?;
    let size = (u64::from(le32(&raw, I_SIZE_HI)?) << 32) | u64::from(le32(&raw, I_SIZE_LO)?);
    let tree = parse_block_tree(io, sb, &raw, mode, flags, size)?;
    let first_blk = match tree {
        BlockTree::Extents { runs, .. } => runs
            .into_iter()
            .find(|r| r.logical == 0 && !r.unwritten)
            .map(|r| r.physical),
        BlockTree::Indirect { root_ptrs, .. } => {
            (root_ptrs[0] != 0).then_some(u64::from(root_ptrs[0]))
        }
        BlockTree::None => None,
    };
    if let Some(jblk0) = first_blk {
        let jbuf = io.read_block(sb.block_size, jblk0)?;
        if be32(&jbuf, 0).ok() == Some(J_MAGIC) && be32(&jbuf, J_START).ok() != Some(0) {
            return Err(refuse(
                "DIRTY_FILESYSTEM",
                "Ext JBD2 journal superblock has non-zero s_start (unrecovered transactions)",
            ));
        }
    }
    Ok(())
}

/// Prepared mutation plan produced by read-only planning so `plan_ext` and `apply_ext` stay exact.
struct PreparedOp {
    plan: ResizePlan,
    /// Raw block-to-block copies executed before metadata writes: `(old_phys, new_phys)`.
    data_copies: Vec<(u64, u64)>,
    /// Fully prepared block writes (metadata, extent, dir, xattr, inode tables, bitmaps).
    block_writes: BTreeMap<u64, Vec<u8>>,
    /// Zero-fills of full block ranges (e.g., new inode tables): `(start_blk, count)`.
    zero_ranges: Vec<(u64, u64)>,
    /// Backup superblock writes: `(phys_block, bytes)`.
    backup_sbs: Vec<(u64, [u8; SUPER_SIZE])>,
    /// Primary superblock bytes (always written last).
    primary_sb: Option<[u8; SUPER_SIZE]>,
    /// On grow, ensure regular file length covers `offset + grow_target_len`.
    grow_target_len: Option<u64>,
}

impl PreparedOp {
    fn execute(
        self,
        path: &Path,
        offset: u64,
        current_len: u64,
        block_size: u32,
    ) -> Result<ResizePlan> {
        if self.plan.direction == "noop" {
            return Ok(self.plan);
        }
        let span = self
            .grow_target_len
            .map_or(current_len, |g| g.max(current_len));
        // Read source blocks through the same handle before overwriting any destination.
        let mut io = PartIo::open_write(path, offset, span)?;
        if let Some(target_len) = self.grow_target_len {
            io.ensure_file_len(target_len)?;
        }

        // 1. Copy relocated tail data blocks into fresh surviving free blocks.
        for (src, dst) in self.data_copies {
            let data = io.read_block(block_size, src)?;
            io.write_block(block_size, dst, &data)?;
        }

        // 2. Zero newly appended inode table blocks (if any).
        if !self.zero_ranges.is_empty() {
            let zeros = vec![0u8; block_size as usize];
            for (start, count) in self.zero_ranges {
                for b in start..start + count {
                    io.write_block(block_size, b, &zeros)?;
                }
            }
        }

        // 3. Write prepared metadata blocks (extent trees, dirs, xattrs, inode tables, bitmaps, GDTs).
        for (blk, buf) in self.block_writes {
            io.write_block(block_size, blk, &buf)?;
        }

        // 4. Write backup superblocks.
        for (blk, sb_bytes) in self.backup_sbs {
            // Backup superblock starts at byte 0 of its block (even for 1 KiB block size).
            io.write_at(blk * u64::from(block_size), &sb_bytes)?;
        }

        // 5. Write primary superblock last.
        if let Some(sb_bytes) = self.primary_sb {
            io.write_at(SUPER_OFFSET, &sb_bytes)?;
        }

        io.sync_all()?;
        Ok(self.plan)
    }
}

fn prepare_resize(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<(u32, PreparedOp)> {
    let mut io = PartIo::open_read(path, offset, current_len)?;
    let sb = ExtSb::parse(&mut io)?;
    let bs = sb.block_size;
    let unit = u64::from(bs);

    let mut groups = Vec::with_capacity(sb.groups as usize);
    for g in 0..sb.groups {
        groups.push(GroupState::load(&mut io, &sb, g)?);
    }

    // Also verify JBD2 journal superblock has s_start == 0 when a journal is present.
    check_journal_clean(&mut io, &sb, &groups)?;

    let mut warnings = Vec::new();
    let new_block_count = target_len / unit;
    if !target_len.is_multiple_of(unit) {
        warnings.push(format!(
            "target length {target_len} rounded down to block boundary {}",
            new_block_count * unit
        ));
    }
    if new_block_count <= u64::from(sb.first_data_block) + 1 {
        return Err(refuse(
            "INSUFFICIENT_SPACE",
            "target size is too small for Ext superblock and group descriptor table",
        ));
    }

    let current_bytes = sb.block_count * unit;
    let target_bytes = new_block_count * unit;
    let max_bytes = Some(sb.max_blocks_limit().saturating_mul(unit));

    if new_block_count == sb.block_count {
        let min_bytes = estimate_min_bytes(&mut io, &sb, &groups)?;
        return Ok((
            bs,
            PreparedOp {
                plan: ResizePlan {
                    filesystem: sb.filesystem_name(),
                    direction: "noop",
                    current_bytes,
                    target_bytes,
                    min_bytes,
                    max_bytes,
                    unit_bytes: unit,
                    relocated_units: 0,
                    relocated_inodes: 0,
                    affected_files: Vec::new(),
                    warnings,
                },
                data_copies: Vec::new(),
                block_writes: BTreeMap::new(),
                zero_ranges: Vec::new(),
                backup_sbs: Vec::new(),
                primary_sb: None,
                grow_target_len: None,
            },
        ));
    }

    let op = if new_block_count < sb.block_count {
        prepare_shrink(&mut io, &sb, groups, new_block_count, warnings, max_bytes)?
    } else {
        prepare_grow(&mut io, &sb, groups, new_block_count, warnings, max_bytes)?
    };
    Ok((bs, op))
}

fn estimate_min_bytes(io: &mut PartIo, sb: &ExtSb, groups: &[GroupState]) -> Result<u64> {
    let old_gdt_blocks = sb.gdt_blocks_for(sb.groups);
    let itable_len = sb.itable_blocks();
    let mut min_blocks =
        u64::from(sb.first_data_block) + 1 + old_gdt_blocks + u64::from(sb.reserved_gdt);
    let mut used_non_reserved_inodes = 0u64;
    let mut used_blocks_total = 0u64;
    let reserved_in_g0 = u64::from(sb.first_ino.saturating_sub(1));

    for g in groups {
        let g_blocks = sb.group_blocks(sb.block_count, g.number);
        let free = if g.flags & EXT4_BG_BLOCK_UNINIT != 0 {
            g_blocks
        } else {
            (0..g_blocks as usize)
                .filter(|&b| !get_bit(&g.bb, b))
                .count() as u64
        };
        used_blocks_total += g_blocks.saturating_sub(free);

        if g.flags & EXT4_BG_INODE_UNINIT == 0 {
            for local in 0..sb.inodes_per_group {
                let ino = g.number * u64::from(sb.inodes_per_group) + u64::from(local) + 1;
                if ino >= u64::from(sb.first_ino) && get_bit(&g.ib, local as usize) {
                    used_non_reserved_inodes += 1;
                }
            }
        }
    }

    let min_groups_inodes = (reserved_in_g0 + used_non_reserved_inodes)
        .div_ceil(u64::from(sb.inodes_per_group))
        .max(1)
        .max(u64::from(sb.orphan_file_ino).div_ceil(u64::from(sb.inodes_per_group)));
    for g in 0..min_groups_inodes.min(sb.groups) {
        let gs = &groups[g as usize];
        min_blocks = min_blocks
            .max(gs.block_bitmap_blk + 1)
            .max(gs.inode_bitmap_blk + 1)
            .max(gs.inode_table_blk + itable_len);
        if sb.has_backup(g) {
            min_blocks =
                min_blocks.max(sb.group_base(g) + 1 + old_gdt_blocks + u64::from(sb.reserved_gdt));
        }
    }

    if let Ok(jblks) = collect_special_inode_blocks(io, sb, groups, sb.journal_ino)
        && let Some(&last) = jblks.iter().next_back()
    {
        min_blocks = min_blocks.max(last + 1);
    }
    if sb.orphan_file_ino != 0
        && let Ok(oblks) = collect_special_inode_blocks(io, sb, groups, sb.orphan_file_ino)
        && let Some(&last) = oblks.iter().next_back()
    {
        min_blocks = min_blocks.max(last + 1);
    }

    // Account for total currently used blocks across surviving layout.
    min_blocks = min_blocks
        .max(u64::from(sb.first_data_block) + used_blocks_total)
        .min(sb.block_count);
    Ok(min_blocks * u64::from(sb.block_size))
}

fn prepare_shrink(
    io: &mut PartIo,
    sb: &ExtSb,
    mut groups: Vec<GroupState>,
    new_block_count: u64,
    mut warnings: Vec<String>,
    max_bytes: Option<u64>,
) -> Result<PreparedOp> {
    let unit = u64::from(sb.block_size);
    let old_groups = sb.groups;
    let old_gdt_blocks = sb.gdt_blocks_for(old_groups);
    let new_groups =
        (new_block_count - u64::from(sb.first_data_block)).div_ceil(u64::from(sb.blocks_per_group));
    let new_inodes_u64 = new_groups * u64::from(sb.inodes_per_group);
    if new_inodes_u64 > u64::from(u32::MAX) {
        return Err(Error::Invalid("new inode count exceeds u32".into()));
    }
    let new_inodes = new_inodes_u64 as u32;
    let itable_len = sb.itable_blocks();
    let min_bytes = estimate_min_bytes(io, sb, &groups)?;

    // Check reserved inode bounds.
    if new_inodes < sb.first_ino || (sb.orphan_file_ino != 0 && new_inodes < sb.orphan_file_ino) {
        return Err(refuse(
            "EXT_METADATA_IN_TAIL",
            "target size truncates reserved Ext inodes",
        ));
    }

    // Check every surviving group's metadata stays strictly below new_block_count.
    for g in 0..new_groups {
        let gs = &groups[g as usize];
        if gs.block_bitmap_blk >= new_block_count
            || gs.inode_bitmap_blk >= new_block_count
            || gs.inode_table_blk + itable_len > new_block_count
        {
            return Err(refuse(
                "EXT_METADATA_IN_TAIL",
                format!("group {g} bitmap or inode table lies in truncated tail"),
            ));
        }
        if sb.has_backup(g) {
            let meta_end = sb.group_base(g) + 1 + old_gdt_blocks + u64::from(sb.reserved_gdt);
            if meta_end > new_block_count {
                return Err(refuse(
                    "EXT_METADATA_IN_TAIL",
                    format!("group {g} superblock/GDT/reserved GDT lies in truncated tail"),
                ));
            }
        }
    }

    // Protect journal inode 8 blocks; refuse honestly if any sit in the tail.
    if sb.journal_ino != 0 {
        let jblks = collect_special_inode_blocks(io, sb, &groups, sb.journal_ino)?;
        if let Some(&tail_blk) = jblks.iter().find(|&&b| b >= new_block_count) {
            return Err(refuse(
                "EXT_JOURNAL_IN_TAIL",
                format!(
                    "journal inode {} owns block {tail_blk} >= {new_block_count}",
                    sb.journal_ino
                ),
            ));
        }
    }

    // Protect orphan file inode blocks; refuse honestly if any sit in the tail.
    if sb.orphan_file_ino != 0 {
        let oblks = collect_special_inode_blocks(io, sb, &groups, sb.orphan_file_ino)?;
        if let Some(&tail_blk) = oblks.iter().find(|&&b| b >= new_block_count) {
            return Err(refuse(
                "EXT_METADATA_IN_TAIL",
                format!(
                    "orphan file inode {} owns block {tail_blk} >= {new_block_count}",
                    sb.orphan_file_ino
                ),
            ));
        }
    }

    // Collect resize_inode (inode 7) edits for truncated backup groups.
    let mut resize_inode_edit: Option<ResizeInodeEdit> = None;
    if sb.has_resize_inode() {
        let idx = (RESIZE_INO - 1) as usize;
        let g = idx / sb.inodes_per_group as usize;
        let local = idx % sb.inodes_per_group as usize;
        if groups[g].flags & EXT4_BG_INODE_UNINIT == 0 && get_bit(&groups[g].ib, local) {
            let mut raw = read_inode_raw(io, sb, &groups, RESIZE_INO)?;
            let flags = le32(&raw, I_FLAGS)?;
            if flags & EXT4_EXTENTS_FL == 0 {
                let dind = le32(&raw, I_BLOCK + 13 * 4)?;
                if dind != 0 {
                    if u64::from(dind) >= new_block_count {
                        return Err(refuse(
                            "EXT_METADATA_IN_TAIL",
                            "resize_inode DIND block lies in truncated tail",
                        ));
                    }
                    let dind_buf = io.read_block(sb.block_size, u64::from(dind))?;
                    let mut ind_edits = BTreeMap::new();
                    let mut removed_blocks = 0u64;
                    for chunk in dind_buf.as_chunks::<4>().0 {
                        let ind_ptr = u32::from_le_bytes(*chunk);
                        if ind_ptr == 0 {
                            continue;
                        }
                        if u64::from(ind_ptr) >= new_block_count {
                            return Err(refuse(
                                "EXT_METADATA_IN_TAIL",
                                "resize_inode IND block lies in truncated tail",
                            ));
                        }
                        let mut ind_buf = io.read_block(sb.block_size, u64::from(ind_ptr))?;
                        let mut ind_dirty = false;
                        for entry in ind_buf.as_chunks_mut::<4>().0 {
                            let target = u32::from_le_bytes(*entry);
                            if target != 0 && u64::from(target) >= new_block_count {
                                *entry = [0; 4];
                                removed_blocks += 1;
                                ind_dirty = true;
                            }
                        }
                        if ind_dirty {
                            ind_edits.insert(u64::from(ind_ptr), ind_buf);
                        }
                    }
                    if removed_blocks > 0 {
                        let cur_ib = sb.i_blocks(&raw)?;
                        let delta = removed_blocks * sb.i_blocks_unit(flags);
                        sb.set_i_blocks(&mut raw, cur_ib.saturating_sub(delta))?;
                        sb.update_inode_csum(RESIZE_INO, &mut raw)?;
                        resize_inode_edit = Some((raw, ind_edits));
                    }
                }
            }
        }
    }

    // Build path map for reporting affected files before modifying anything.
    let path_map = build_path_map(io, sb, &groups);

    // Load ALL allocated inodes (except special metadata inodes 7, 8, orphan_file_ino).
    let mut inodes: Vec<InodeInfo> = Vec::new();
    let mut tail_inodes: Vec<usize> = Vec::new();
    for g in 0..old_groups as usize {
        if groups[g].flags & EXT4_BG_INODE_UNINIT != 0 {
            continue;
        }
        for local in 0..sb.inodes_per_group {
            if !get_bit(&groups[g].ib, local as usize) {
                continue;
            }
            let ino = (g as u32) * sb.inodes_per_group + local + 1;
            if ino == sb.journal_ino
                || ino == sb.orphan_file_ino
                || (sb.has_resize_inode() && ino == RESIZE_INO)
            {
                continue;
            }
            let raw = read_inode_raw(io, sb, &groups, ino)?;
            let mode = le16(&raw, I_MODE)?;
            let flags = le32(&raw, I_FLAGS)?;
            let links = le16(&raw, I_LINKS)?;
            if mode == 0 && links == 0 {
                continue;
            }
            if mode & 0xf000 != 0
                && flags & (EXT4_INLINE_DATA_FL | EXT4_ENCRYPT_FL | EXT4_COMPR_FL) != 0
            {
                return Err(refuse(
                    "UNSUPPORTED_FEATURE",
                    format!("inode {ino} uses inline_data, encrypt, or compression"),
                ));
            }
            let kind = mode & 0xf000;
            let size_hi = if kind == 0x8000 || kind == 0x4000 {
                le32(&raw, I_SIZE_HI)?
            } else {
                0
            };
            let size = (u64::from(size_hi) << 32) | u64::from(le32(&raw, I_SIZE_LO)?);
            let generation = le32(&raw, I_GENERATION)?;
            let file_acl = sb.file_acl(&raw)?;
            let tree = parse_block_tree(io, sb, &raw, mode, flags, size)?;
            let idx = inodes.len();
            if ino > new_inodes {
                if ino < sb.first_ino {
                    return Err(refuse(
                        "EXT_METADATA_IN_TAIL",
                        format!("reserved inode {ino} lies in truncated tail"),
                    ));
                }
                tail_inodes.push(idx);
            }
            inodes.push(InodeInfo {
                old_ino: ino,
                new_ino: ino,
                mode,
                flags,
                generation,
                size,
                file_acl,
                raw,
                tree,
                dirty: false,
            });
        }
    }

    // Check total surviving inode capacity before mutating in-memory state.
    let mut inode_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut affected_set: BTreeSet<String> = BTreeSet::new();
    let mut zero_ranges: Vec<(u64, u64)> = Vec::new();
    let mut alloc_ino_cursor = (0usize, 0usize);

    for &idx in &tail_inodes {
        let old_ino = inodes[idx].old_ino;
        let mut found = None;
        for (g, gs) in groups
            .iter_mut()
            .enumerate()
            .take(new_groups as usize)
            .skip(alloc_ino_cursor.0)
        {
            if gs.flags & EXT4_BG_INODE_UNINIT != 0 {
                gs.flags &= !EXT4_BG_INODE_UNINIT;
                gs.ib_dirty = true;
                if gs.flags & EXT4_BG_INODE_ZEROED == 0 {
                    zero_ranges.push((gs.inode_table_blk, itable_len));
                    gs.zero_itable_on_write = true;
                    if sb.has_metadata_csum() || sb.has_gdt_csum() {
                        gs.flags |= EXT4_BG_INODE_ZEROED;
                    }
                }
            }
            let start = if g == alloc_ino_cursor.0 {
                alloc_ino_cursor.1
            } else {
                0
            };
            for local in start..sb.inodes_per_group as usize {
                let candidate = (g as u32) * sb.inodes_per_group + (local as u32) + 1;
                if candidate < sb.first_ino || candidate > new_inodes {
                    continue;
                }
                if !get_bit(&gs.ib, local) {
                    set_bit(&mut gs.ib, local, true);
                    gs.ib_dirty = true;
                    if inodes[idx].is_dir() {
                        gs.used_dirs = gs.used_dirs.saturating_add(1);
                    }
                    alloc_ino_cursor = (g, local + 1);
                    found = Some(candidate);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some(new_ino) = found else {
            return Err(refuse(
                "INSUFFICIENT_SPACE",
                "not enough free inodes in surviving block groups to relocate tail inodes",
            ));
        };
        inodes[idx].new_ino = new_ino;
        inodes[idx].dirty = true;
        inode_map.insert(old_ino, new_ino);
        let label = path_map
            .get(&old_ino)
            .cloned()
            .unwrap_or_else(|| format!("inode:{old_ino}"));
        affected_set.insert(label);
    }

    let relocated_inodes = inode_map.len() as u64;
    let mut allocator = BlockAllocator::new(new_groups as usize, new_block_count);
    let mut data_copies: Vec<(u64, u64)> = Vec::new();
    let mut block_writes: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut deferred_free_blocks: Vec<u64> = Vec::new();
    let mut relocated_units = 0u64;

    // Relocate any shared/unique external xattr blocks (i_file_acl) sitting in the tail.
    let mut xattr_map: BTreeMap<u64, u64> = BTreeMap::new();
    for info in &inodes {
        if info.file_acl >= new_block_count {
            xattr_map.entry(info.file_acl).or_insert(0);
        }
    }
    let xattr_keys: Vec<u64> = xattr_map.keys().copied().collect();
    for old_acl in xattr_keys {
        let new_acl = allocator.alloc(&mut groups, sb, old_gdt_blocks)?;
        let mut buf = io.read_block(sb.block_size, old_acl)?;
        sb.update_xattr_block_csum(new_acl, &mut buf);
        block_writes.insert(new_acl, buf);
        xattr_map.insert(old_acl, new_acl);
        relocated_units += 1;
    }

    // Track final directory block mappings: (orig_pblk, final_pblk) per directory inode.
    struct DirPlan {
        old_ino: u32,
        new_ino: u32,
        generation: u32,
        is_htree: bool,
        blocks: Vec<(u64, u64, u64)>, // (logical, orig_pblk, final_pblk)
    }
    let mut dir_plans: Vec<DirPlan> = Vec::new();

    // Relocate tail data blocks and mapping blocks for every inode.
    for info in &mut inodes {
        let mut file_affected = info.new_ino != info.old_ino;
        if let Some(&new_acl) = xattr_map.get(&info.file_acl) {
            sb.set_file_acl(&mut info.raw, new_acl);
            info.file_acl = new_acl;
            info.dirty = true;
            file_affected = true;
        }
        let inode_moved = info.new_ino != info.old_ino;
        let is_dir = info.is_dir();
        let is_htree = is_dir && (info.flags & EXT4_INDEX_FL != 0);
        let max_dir_blocks = info.size / u64::from(sb.block_size);
        let mut dir_blocks_map: Vec<(u64, u64, u64)> = Vec::new();

        match &mut info.tree {
            BlockTree::Extents {
                runs,
                meta_blocks,
                depth: _,
            } => {
                let any_data_tail = runs.iter().any(|r| r.physical + r.length > new_block_count);
                let any_meta_tail = meta_blocks.iter().any(|&b| b >= new_block_count);
                if any_data_tail || any_meta_tail {
                    let mut new_runs = Vec::with_capacity(runs.len());
                    for r in runs.iter() {
                        for i in 0..r.length {
                            let logical = r.logical + i;
                            let orig_p = r.physical + i;
                            let final_p = if orig_p >= new_block_count {
                                let dst = allocator.alloc(&mut groups, sb, old_gdt_blocks)?;
                                if !is_dir {
                                    data_copies.push((orig_p, dst));
                                }
                                relocated_units += 1;
                                file_affected = true;
                                dst
                            } else {
                                orig_p
                            };
                            if is_dir && !r.unwritten && logical < max_dir_blocks {
                                dir_blocks_map.push((logical, orig_p, final_p));
                            }
                            new_runs.push(ExtRun {
                                logical,
                                physical: final_p,
                                length: 1,
                                unwritten: r.unwritten,
                            });
                        }
                    }
                    let coalesced = coalesce_runs(new_runs);
                    let (new_root, new_ext_blocks) = build_extent_tree(
                        &coalesced,
                        sb,
                        info.new_ino,
                        info.generation,
                        &mut allocator,
                        &mut groups,
                        old_gdt_blocks,
                    )?;
                    // Count relocated external extent tree blocks and defer-free surviving old ones.
                    let old_meta_count = meta_blocks.len() as i64;
                    let new_meta_count = new_ext_blocks.len() as i64;
                    for &old_mb in meta_blocks.iter() {
                        if old_mb < new_block_count {
                            deferred_free_blocks.push(old_mb);
                        } else {
                            relocated_units += 1;
                            file_affected = true;
                        }
                    }
                    for (mb, buf) in new_ext_blocks {
                        block_writes.insert(mb, buf);
                    }
                    info.raw[I_BLOCK..I_BLOCK + 60].copy_from_slice(&new_root);
                    if old_meta_count != new_meta_count {
                        let cur_ib = sb.i_blocks(&info.raw)?;
                        let unit_ib = sb.i_blocks_unit(info.flags) as i64;
                        let delta = (new_meta_count - old_meta_count) * unit_ib;
                        let updated = if delta >= 0 {
                            cur_ib.saturating_add(delta as u64)
                        } else {
                            cur_ib.saturating_sub((-delta) as u64)
                        };
                        sb.set_i_blocks(&mut info.raw, updated)?;
                    }
                    info.dirty = true;
                } else {
                    // No blocks moved, but if inode moved, re-checksum external extent blocks!
                    if inode_moved && sb.has_metadata_csum() {
                        for &mb in meta_blocks.iter() {
                            let mut buf = io.read_block(sb.block_size, mb)?;
                            sb.update_extent_block_csum(info.new_ino, info.generation, &mut buf);
                            block_writes.insert(mb, buf);
                        }
                    }
                    if is_dir {
                        for r in runs.iter().filter(|r| !r.unwritten) {
                            let take = r.length.min(max_dir_blocks.saturating_sub(r.logical));
                            for i in 0..take {
                                dir_blocks_map.push((
                                    r.logical + i,
                                    r.physical + i,
                                    r.physical + i,
                                ));
                            }
                        }
                    }
                }
            }
            BlockTree::Indirect {
                root_ptrs,
                ind_blocks,
                data_blocks: _,
            } => {
                // First relocate any indirect metadata blocks sitting in the tail.
                let mut ind_remap: BTreeMap<u64, u64> = BTreeMap::new();
                let mut data_remap: BTreeMap<u64, u64> = BTreeMap::new();
                let ind_keys: Vec<u64> = ind_blocks.keys().copied().collect();
                for &old_mb in &ind_keys {
                    if old_mb >= new_block_count {
                        let new_mb = allocator.alloc(&mut groups, sb, old_gdt_blocks)?;
                        ind_remap.insert(old_mb, new_mb);
                        relocated_units += 1;
                        file_affected = true;
                    }
                }
                // Recursive helper walking direct/IND/DIND/TIND slots and remapping tail blocks.
                struct IndCtx<'a> {
                    sb: &'a ExtSb,
                    groups: &'a mut [GroupState],
                    alloc: &'a mut BlockAllocator,
                    old_gdt_blocks: u64,
                    new_block_count: u64,
                    ind_blocks: &'a mut BTreeMap<u64, Vec<u8>>,
                    ind_remap: &'a BTreeMap<u64, u64>,
                    data_remap: &'a mut BTreeMap<u64, u64>,
                    data_copies: &'a mut Vec<(u64, u64)>,
                    is_dir: bool,
                    max_dir_blocks: u64,
                    dir_blocks_map: &'a mut Vec<(u64, u64, u64)>,
                    relocated_units: &'a mut u64,
                    file_affected: &'a mut bool,
                    root_dirty: bool,
                }
                fn visit_ind(
                    ctx: &mut IndCtx<'_>,
                    ptr: u32,
                    depth: u32,
                    logical: u64,
                ) -> Result<u32> {
                    if ptr == 0 {
                        return Ok(0);
                    }
                    let orig = u64::from(ptr);
                    if depth == 0 {
                        let final_p = if orig >= ctx.new_block_count {
                            if let Some(&mapped) = ctx.data_remap.get(&orig) {
                                mapped
                            } else {
                                let dst =
                                    ctx.alloc.alloc(ctx.groups, ctx.sb, ctx.old_gdt_blocks)?;
                                if !ctx.is_dir {
                                    ctx.data_copies.push((orig, dst));
                                }
                                ctx.data_remap.insert(orig, dst);
                                *ctx.relocated_units += 1;
                                *ctx.file_affected = true;
                                dst
                            }
                        } else {
                            orig
                        };
                        if ctx.is_dir && logical < ctx.max_dir_blocks {
                            ctx.dir_blocks_map.push((logical, orig, final_p));
                        }
                        return Ok(final_p as u32);
                    }
                    let stride = u64::from(ctx.sb.block_size / 4).pow(depth - 1);
                    let mut buf =
                        ctx.ind_blocks.get(&orig).cloned().ok_or_else(|| {
                            Error::Invalid("missing cached indirect block".into())
                        })?;
                    let mut buf_dirty = false;
                    for (i, chunk) in buf.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                        let child_ptr = u32::from_le_bytes(*chunk);
                        if child_ptr == 0 {
                            continue;
                        }
                        let new_child =
                            visit_ind(ctx, child_ptr, depth - 1, logical + (i as u64) * stride)?;
                        if new_child != child_ptr {
                            *chunk = new_child.to_le_bytes();
                            buf_dirty = true;
                        }
                    }
                    let final_mb = ctx.ind_remap.get(&orig).copied().unwrap_or(orig);
                    if buf_dirty || final_mb != orig {
                        ctx.ind_blocks.insert(orig, buf);
                    }
                    Ok(final_mb as u32)
                }

                let mut ctx = IndCtx {
                    sb,
                    groups: &mut groups,
                    alloc: &mut allocator,
                    old_gdt_blocks,
                    new_block_count,
                    ind_blocks,
                    ind_remap: &ind_remap,
                    data_remap: &mut data_remap,
                    data_copies: &mut data_copies,
                    is_dir,
                    max_dir_blocks,
                    dir_blocks_map: &mut dir_blocks_map,
                    relocated_units: &mut relocated_units,
                    file_affected: &mut file_affected,
                    root_dirty: false,
                };
                let fanout = u64::from(sb.block_size / 4);
                let mut logical = 0u64;
                for (slot, ptr) in root_ptrs.iter_mut().enumerate() {
                    let depth = slot.saturating_sub(11) as u32;
                    let new_ptr = visit_ind(&mut ctx, *ptr, depth, logical)?;
                    if new_ptr != *ptr {
                        *ptr = new_ptr;
                        ctx.root_dirty = true;
                    }
                    logical += fanout.pow(depth);
                }
                let root_dirty = ctx.root_dirty;
                let ind_changed = !ind_remap.is_empty() || !data_remap.is_empty();
                if ind_changed {
                    for (&orig_mb, buf) in ind_blocks.iter() {
                        let final_mb = ind_remap.get(&orig_mb).copied().unwrap_or(orig_mb);
                        block_writes.insert(final_mb, buf.clone());
                    }
                }
                if root_dirty {
                    for (slot, &ptr) in root_ptrs.iter().enumerate() {
                        put_le32(&mut info.raw, I_BLOCK + slot * 4, ptr);
                    }
                    info.dirty = true;
                }
            }
            BlockTree::None => {}
        }

        if is_dir {
            dir_plans.push(DirPlan {
                old_ino: info.old_ino,
                new_ino: info.new_ino,
                generation: info.generation,
                is_htree,
                blocks: dir_blocks_map,
            });
        }

        if file_affected && (info.is_reg() || info.is_dir() || info.is_symlink()) {
            let label = path_map
                .get(&info.old_ino)
                .cloned()
                .unwrap_or_else(|| format!("inode:{}", info.old_ino));
            affected_set.insert(label);
        }
    }

    // Update ALL directory entries (., .., children, and hard links) and directory checksums.
    let bs = sb.block_size;
    let typed = sb.has_filetype();
    for dp in &dir_plans {
        let dir_moved = dp.new_ino != dp.old_ino;
        for &(logical, orig_pblk, final_pblk) in &dp.blocks {
            let mut buf = io.read_block(bs, orig_pblk)?;
            let mut dirty = false;
            let htree_root = dp.is_htree && logical == 0 && is_htree_root(&buf);
            let htree_inner = dp.is_htree && logical > 0 && is_htree_interior(&buf);

            if htree_root {
                let dot_ino = le32(&buf, DE_INODE)?;
                if let Some(&new_dot) = inode_map.get(&dot_ino) {
                    put_le32(&mut buf, DE_INODE, new_dot);
                    dirty = true;
                } else if dir_moved && dot_ino == dp.old_ino {
                    put_le32(&mut buf, DE_INODE, dp.new_ino);
                    dirty = true;
                }
                let dd_ino = le32(&buf, 12 + DE_INODE)?;
                if let Some(&new_dd) = inode_map.get(&dd_ino) {
                    put_le32(&mut buf, 12 + DE_INODE, new_dd);
                    dirty = true;
                }
                if dirty || dir_moved {
                    sb.update_dx_csum(dp.new_ino, dp.generation, true, &mut buf)?;
                }
            } else if htree_inner {
                if dir_moved {
                    sb.update_dx_csum(dp.new_ino, dp.generation, false, &mut buf)?;
                    dirty = true;
                }
            } else {
                let mut pos = 0usize;
                while pos < buf.len() {
                    let slice = &buf[pos..];
                    let entry_ino = le32(slice, DE_INODE)?;
                    let raw_len = le16(slice, DE_RECORD)?;
                    let rec_len = if bs == 65536 && raw_len == u16::MAX {
                        65536
                    } else {
                        usize::from(raw_len)
                    };
                    if rec_len < DE_NAME || !rec_len.is_multiple_of(4) || pos + rec_len > buf.len()
                    {
                        return Err(Error::Invalid("corrupt directory entry rec_len".into()));
                    }
                    if entry_ino != 0
                        && let Some(&new_ino) = inode_map.get(&entry_ino)
                    {
                        let name_len = if typed {
                            usize::from(buf[pos + DE_NAME_LEN])
                        } else {
                            usize::from(le16(&buf[pos..], DE_NAME_LEN)?)
                        };
                        let name_copy = (name_len > 0 && pos + DE_NAME + name_len <= pos + rec_len)
                            .then(|| buf[pos + DE_NAME..pos + DE_NAME + name_len].to_vec());
                        put_le32(&mut buf, pos + DE_INODE, new_ino);
                        dirty = true;
                        if let Some(name) = name_copy
                            && name != b"."
                            && name != b".."
                        {
                            let label = path_map
                                .get(&entry_ino)
                                .cloned()
                                .unwrap_or_else(|| format!("inode:{entry_ino}"));
                            affected_set.insert(label);
                        }
                    }
                    pos += rec_len;
                }
                if dirty || dir_moved {
                    sb.update_dirblock_csum(dp.new_ino, dp.generation, &mut buf);
                }
            }

            if dirty || dir_moved || final_pblk != orig_pblk {
                block_writes.insert(final_pblk, buf);
            }
        }
    }

    // Write modified and relocated inodes into their destination inode table blocks.
    let per_blk = sb.block_size / u32::from(sb.inode_size);
    let isz = usize::from(sb.inode_size);
    let mut table_edits: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut stage_inode =
        |ino: u32, raw: &[u8], groups: &[GroupState], io: &mut PartIo| -> Result<()> {
            let idx = ino - 1;
            let g = (idx / sb.inodes_per_group) as usize;
            let local = idx % sb.inodes_per_group;
            let blk = groups[g].inode_table_blk + u64::from(local / per_blk);
            let slot = (local % per_blk) as usize;
            let entry_buf = match table_edits.entry(blk) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    let raw_blk = if groups[g].zero_itable_on_write {
                        vec![0u8; bs as usize]
                    } else {
                        io.read_block(bs, blk)?
                    };
                    e.insert(raw_blk)
                }
            };
            entry_buf[slot * isz..(slot + 1) * isz].copy_from_slice(raw);
            Ok(())
        };

    for info in &mut inodes {
        if !info.dirty {
            continue;
        }
        sb.update_inode_csum(info.new_ino, &mut info.raw)?;
        stage_inode(info.new_ino, &info.raw, &groups, io)?;
    }

    if let Some((raw, ind_edits)) = resize_inode_edit {
        stage_inode(RESIZE_INO, &raw, &groups, io)?;
        for (blk, buf) in ind_edits {
            block_writes.insert(blk, buf);
        }
    }

    for (blk, buf) in table_edits {
        block_writes.insert(blk, buf);
    }

    // Defer-free surviving old external extent blocks and flex_bg metadata of truncated groups.
    for gs in groups
        .iter()
        .take(old_groups as usize)
        .skip(new_groups as usize)
    {
        if gs.block_bitmap_blk < new_block_count {
            deferred_free_blocks.push(gs.block_bitmap_blk);
        }
        if gs.inode_bitmap_blk < new_block_count {
            deferred_free_blocks.push(gs.inode_bitmap_blk);
        }
        for b in gs.inode_table_blk..gs.inode_table_blk + itable_len {
            if b < new_block_count {
                deferred_free_blocks.push(b);
            }
        }
    }
    for blk in deferred_free_blocks {
        let (g, bit) = sb.group_of_block(blk)?;
        let gi = g as usize;
        if gi < new_groups as usize && groups[gi].flags & EXT4_BG_BLOCK_UNINIT == 0 {
            set_bit(&mut groups[gi].bb, bit as usize, false);
            groups[gi].bb_dirty = true;
        }
    }

    // Pad the final surviving group's block bitmap beyond new_block_count.
    // A partial final group must never remain EXT4_BG_BLOCK_UNINIT, or e2fsck rejects its padding.
    let last_g = (new_groups - 1) as usize;
    let new_last_blocks = sb.group_blocks(new_block_count, new_groups - 1);
    let old_last_blocks = sb.group_blocks(sb.block_count, new_groups - 1);
    if new_last_blocks < old_last_blocks {
        if groups[last_g].flags & EXT4_BG_BLOCK_UNINIT != 0 {
            groups[last_g].flags &= !EXT4_BG_BLOCK_UNINIT;
            mark_group_metadata(&mut groups, sb, last_g, old_gdt_blocks);
        }
        for bit in new_last_blocks as usize..old_last_blocks as usize {
            set_bit(&mut groups[last_g].bb, bit, true);
        }
        pad_bitmap(&mut groups[last_g].bb, new_last_blocks as usize);
        groups[last_g].bb_dirty = true;
    }

    // Recompute counters & bitmap checksums for every surviving group.
    let mut total_free_blocks = 0u64;
    let mut total_free_inodes = 0u32;
    for gs in groups.iter_mut().take(new_groups as usize) {
        let g_blocks = sb.group_blocks(new_block_count, gs.number);
        if gs.flags & EXT4_BG_BLOCK_UNINIT == 0 {
            let free_b = (0..g_blocks as usize)
                .filter(|&b| !get_bit(&gs.bb, b))
                .count() as u32;
            gs.free_blocks = free_b;
        } else if gs.number == new_groups - 1 && new_last_blocks < old_last_blocks {
            gs.free_blocks = gs
                .free_blocks
                .saturating_sub((old_last_blocks - new_last_blocks) as u32);
        }
        if gs.flags & EXT4_BG_INODE_UNINIT == 0 {
            let mut free_i = 0u32;
            let mut highest_used: Option<u32> = None;
            for local in 0..sb.inodes_per_group {
                if get_bit(&gs.ib, local as usize) {
                    highest_used = Some(local);
                } else {
                    free_i += 1;
                }
            }
            gs.free_inodes = free_i;
            gs.itable_unused = match highest_used {
                Some(h) => sb.inodes_per_group - (h + 1),
                None => sb.inodes_per_group,
            };
        } else {
            gs.free_inodes = sb.inodes_per_group;
            gs.itable_unused = sb.inodes_per_group;
        }
        total_free_blocks += u64::from(gs.free_blocks);
        total_free_inodes += gs.free_inodes;
        if gs.bb_dirty {
            block_writes.insert(gs.block_bitmap_blk, gs.bb.clone());
        }
        if gs.ib_dirty {
            block_writes.insert(gs.inode_bitmap_blk, gs.ib.clone());
        }
    }

    // Recompute overhead blocks delta for removed groups.
    let mut removed_overhead = 0u64;
    for g in new_groups..old_groups {
        removed_overhead += 2 + itable_len;
        if sb.has_backup(g) {
            removed_overhead += 1 + old_gdt_blocks + u64::from(sb.reserved_gdt);
        }
    }
    let new_overhead = sb.overhead_blocks.saturating_sub(removed_overhead as u32);
    let new_r_blocks = if sb.reserved_blocks >= new_block_count {
        new_block_count / 20
    } else {
        sb.reserved_blocks
    };

    // Build primary + backup GDT blocks.
    let new_gdt_blocks = sb.gdt_blocks_for(new_groups);
    let mut gdt_bytes = vec![0u8; (new_gdt_blocks as usize) * (bs as usize)];
    let stride = usize::from(sb.desc_size);
    for (i, gs) in groups.iter_mut().take(new_groups as usize).enumerate() {
        let encoded = gs.encode_desc(sb);
        gdt_bytes[i * stride..(i + 1) * stride].copy_from_slice(encoded);
    }
    for g in 0..new_groups {
        if sb.has_backup(g) {
            let gdt_start = sb.group_base(g) + 1;
            for b in 0..new_gdt_blocks as usize {
                block_writes.insert(
                    gdt_start + b as u64,
                    gdt_bytes[b * (bs as usize)..(b + 1) * (bs as usize)].to_vec(),
                );
            }
        }
    }

    // Build primary + backup superblocks.
    let primary_sb = sb.build_sb_bytes(&SbUpdate {
        block_group_nr: 0,
        new_block_count,
        new_inodes_count: new_inodes,
        new_free_blocks: total_free_blocks,
        new_free_inodes: total_free_inodes,
        new_r_blocks,
        new_reserved_gdt: sb.reserved_gdt,
        new_overhead_blocks: new_overhead,
    });
    let mut backup_sbs = Vec::new();
    for g in 1..new_groups {
        if sb.has_backup(g) {
            let b_sb = sb.build_sb_bytes(&SbUpdate {
                block_group_nr: g as u16,
                new_block_count,
                new_inodes_count: new_inodes,
                new_free_blocks: total_free_blocks,
                new_free_inodes: total_free_inodes,
                new_r_blocks,
                new_reserved_gdt: sb.reserved_gdt,
                new_overhead_blocks: new_overhead,
            });
            backup_sbs.push((sb.group_base(g), b_sb));
        }
    }

    let affected_files: Vec<String> = affected_set.into_iter().collect();
    if relocated_units > 0 || relocated_inodes > 0 {
        warnings.push(format!(
            "relocated {relocated_units} tail block(s) and {relocated_inodes} tail inode(s)"
        ));
    }

    Ok(PreparedOp {
        plan: ResizePlan {
            filesystem: sb.filesystem_name(),
            direction: "shrink",
            current_bytes: sb.block_count * unit,
            target_bytes: new_block_count * unit,
            min_bytes: min_bytes.min(sb.block_count * unit),
            max_bytes,
            unit_bytes: unit,
            relocated_units,
            relocated_inodes,
            affected_files,
            warnings,
        },
        data_copies,
        block_writes,
        zero_ranges,
        backup_sbs,
        primary_sb: Some(primary_sb),
        grow_target_len: None,
    })
}

fn prepare_grow(
    io: &mut PartIo,
    sb: &ExtSb,
    mut groups: Vec<GroupState>,
    new_block_count: u64,
    warnings: Vec<String>,
    max_bytes: Option<u64>,
) -> Result<PreparedOp> {
    let unit = u64::from(sb.block_size);
    let bs = sb.block_size as usize;
    let old_groups = sb.groups;
    let old_gdt_blocks = sb.gdt_blocks_for(old_groups);
    let new_groups =
        (new_block_count - u64::from(sb.first_data_block)).div_ceil(u64::from(sb.blocks_per_group));
    let new_gdt_blocks = sb.gdt_blocks_for(new_groups);
    let max_gdt_blocks = old_gdt_blocks + u64::from(sb.reserved_gdt);
    let min_bytes = estimate_min_bytes(io, sb, &groups)?;

    if new_gdt_blocks > max_gdt_blocks {
        return Err(refuse(
            "EXT_GDT_LIMIT",
            format!(
                "growing to {new_groups} groups requires {new_gdt_blocks} GDT blocks, exceeding available {max_gdt_blocks} (max_bytes={})",
                max_bytes.unwrap_or(0)
            ),
        ));
    }
    let new_inodes_u64 = new_groups * u64::from(sb.inodes_per_group);
    if (!sb.wide() && new_block_count > u64::from(u32::MAX)) || new_inodes_u64 > u64::from(u32::MAX)
    {
        return Err(refuse(
            "EXT_GDT_LIMIT",
            format!(
                "target size exceeds 32-bit Ext block/inode limit (max_bytes={})",
                max_bytes.unwrap_or(0)
            ),
        ));
    }
    let new_inodes = new_inodes_u64 as u32;
    let consumed_gdt = (new_gdt_blocks - old_gdt_blocks) as u16;
    let new_reserved_gdt = sb.reserved_gdt.saturating_sub(consumed_gdt);
    let itable_len = sb.itable_blocks();

    let mut block_writes: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut zero_ranges: Vec<(u64, u64)> = Vec::new();
    let mut added_overhead = 0u64;

    // 1. Extend old final block group if it was partial.
    let old_last = (old_groups - 1) as usize;
    let old_last_blocks = sb.group_blocks(sb.block_count, old_groups - 1);
    let new_last_blocks = sb.group_blocks(new_block_count, old_groups - 1);
    if new_last_blocks > old_last_blocks {
        let delta = new_last_blocks - old_last_blocks;
        if groups[old_last].flags & EXT4_BG_BLOCK_UNINIT == 0 {
            for bit in old_last_blocks as usize..new_last_blocks as usize {
                set_bit(&mut groups[old_last].bb, bit, false);
            }
            pad_bitmap(&mut groups[old_last].bb, new_last_blocks as usize);
            groups[old_last].bb_dirty = true;
            block_writes.insert(
                groups[old_last].block_bitmap_blk,
                groups[old_last].bb.clone(),
            );
        }
        groups[old_last].free_blocks = groups[old_last].free_blocks.saturating_add(delta as u32);
    }

    // 2. Append new block groups.
    let mut new_backup_groups: Vec<u64> = Vec::new();
    for g in old_groups..new_groups {
        let base = sb.group_base(g);
        let grp_blocks = sb.group_blocks(new_block_count, g);
        let has_bk = sb.has_backup(g);
        let backup_meta = if has_bk {
            1 + new_gdt_blocks + u64::from(new_reserved_gdt)
        } else {
            0
        };
        let total_meta = backup_meta + 2 + itable_len;
        if grp_blocks <= total_meta {
            return Err(refuse(
                "INSUFFICIENT_SPACE",
                format!(
                    "new trailing group {g} has {grp_blocks} block(s), needing > {total_meta} for metadata"
                ),
            ));
        }
        if has_bk {
            new_backup_groups.push(g);
            if new_reserved_gdt > 0 {
                zero_ranges.push((base + 1 + new_gdt_blocks, u64::from(new_reserved_gdt)));
            }
        }
        let bb_blk = base + backup_meta;
        let ib_blk = bb_blk + 1;
        let it_blk = ib_blk + 1;
        zero_ranges.push((it_blk, itable_len));

        let mut bb = vec![0u8; bs];
        for bit in 0..total_meta as usize {
            set_bit(&mut bb, bit, true);
        }
        pad_bitmap(&mut bb, grp_blocks as usize);

        let mut ib = vec![0u8; bs];
        pad_bitmap(&mut ib, sb.inodes_per_group as usize);

        block_writes.insert(bb_blk, bb.clone());
        block_writes.insert(ib_blk, ib.clone());

        let flags = if sb.has_metadata_csum() || sb.has_gdt_csum() {
            EXT4_BG_INODE_ZEROED
        } else {
            0
        };
        added_overhead += total_meta;
        groups.push(GroupState {
            number: g,
            block_bitmap_blk: bb_blk,
            inode_bitmap_blk: ib_blk,
            inode_table_blk: it_blk,
            free_blocks: (grp_blocks - total_meta) as u32,
            free_inodes: sb.inodes_per_group,
            used_dirs: 0,
            itable_unused: sb.inodes_per_group,
            flags,
            raw: vec![0u8; usize::from(sb.desc_size)],
            bb,
            ib,
            bb_dirty: false,
            ib_dirty: false,
            zero_itable_on_write: false,
        });
    }

    // 3. Update resize_inode (inode 7) when consuming GDT blocks or appending backup groups.
    if sb.has_resize_inode()
        && (consumed_gdt > 0 || (!new_backup_groups.is_empty() && new_reserved_gdt > 0))
    {
        let idx = (RESIZE_INO - 1) as usize;
        let g = idx / sb.inodes_per_group as usize;
        let local = idx % sb.inodes_per_group as usize;
        if groups[g].flags & EXT4_BG_INODE_UNINIT == 0 && get_bit(&groups[g].ib, local) {
            let mut raw = read_inode_raw(io, sb, &groups, RESIZE_INO)?;
            let flags = le32(&raw, I_FLAGS)?;
            if flags & EXT4_EXTENTS_FL == 0 {
                let dind = le32(&raw, I_BLOCK + 13 * 4)?;
                if dind != 0 {
                    let mut dind_buf = io.read_block(sb.block_size, u64::from(dind))?;
                    let mut dind_dirty = false;
                    let mut ib_delta: i64 = 0;
                    let ptrs_per_blk = (sb.block_size / 4) as usize;

                    // Remove IND entries for consumed reserved GDT blocks.
                    for c in 0..u64::from(consumed_gdt) {
                        let rel = 1 + old_gdt_blocks + c; // relative to first_data_block
                        let slot = ((rel - 1) as usize) % ptrs_per_blk;
                        let ind_ptr = le32(&dind_buf, slot * 4)?;
                        if ind_ptr != 0 {
                            let ind_buf = io.read_block(sb.block_size, u64::from(ind_ptr))?;
                            let nonzero = ind_buf
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .filter(|x| u32::from_le_bytes(**x) != 0)
                                .count() as i64;
                            ib_delta -= 1 + nonzero;
                            put_le32(&mut dind_buf, slot * 4, 0);
                            dind_dirty = true;
                        }
                    }

                    // Add backup reserved GDT block pointers for newly added backup groups.
                    if !new_backup_groups.is_empty() && new_reserved_gdt > 0 {
                        for k in 0..u64::from(new_reserved_gdt) {
                            let rel = 1 + new_gdt_blocks + k;
                            let slot = ((rel - 1) as usize) % ptrs_per_blk;
                            let ind_ptr = le32(&dind_buf, slot * 4)?;
                            if ind_ptr == 0 {
                                continue;
                            }
                            let mut ind_buf = io.read_block(sb.block_size, u64::from(ind_ptr))?;
                            let mut ind_dirty = false;
                            for &bg in &new_backup_groups {
                                let target = (sb.group_base(bg) + rel) as u32;
                                if let Some(entry) =
                                    ind_buf.as_chunks_mut::<4>().0.iter_mut().find(|e| {
                                        u32::from_le_bytes(**e) == 0
                                            || u32::from_le_bytes(**e) == target
                                    })
                                    && u32::from_le_bytes(*entry) == 0
                                {
                                    *entry = target.to_le_bytes();
                                    ib_delta += 1;
                                    ind_dirty = true;
                                }
                            }
                            if ind_dirty {
                                block_writes.insert(u64::from(ind_ptr), ind_buf);
                            }
                        }
                    }

                    if dind_dirty {
                        block_writes.insert(u64::from(dind), dind_buf);
                    }
                    if ib_delta != 0 {
                        let cur_ib = sb.i_blocks(&raw)?;
                        let unit_ib = sb.i_blocks_unit(flags) as i64;
                        let delta = ib_delta * unit_ib;
                        let updated = if delta >= 0 {
                            cur_ib.saturating_add(delta as u64)
                        } else {
                            cur_ib.saturating_sub((-delta) as u64)
                        };
                        sb.set_i_blocks(&mut raw, updated)?;
                        sb.update_inode_csum(RESIZE_INO, &mut raw)?;
                        let per_blk = sb.block_size / u32::from(sb.inode_size);
                        let isz = usize::from(sb.inode_size);
                        let blk = groups[g].inode_table_blk + u64::from((local as u32) / per_blk);
                        let slot = (local as u32 % per_blk) as usize;
                        let mut tbuf = block_writes
                            .get(&blk)
                            .cloned()
                            .map_or_else(|| io.read_block(sb.block_size, blk), Ok)?;
                        tbuf[slot * isz..(slot + 1) * isz].copy_from_slice(&raw);
                        block_writes.insert(blk, tbuf);
                    }
                }
            }
        }
    }

    // Sum totals across all groups.
    let mut total_free_blocks = 0u64;
    let mut total_free_inodes = 0u32;
    for gs in &groups {
        total_free_blocks += u64::from(gs.free_blocks);
        total_free_inodes += gs.free_inodes;
    }

    // Encode GDT and stage primary + backup GDTs.
    let mut gdt_bytes = vec![0u8; (new_gdt_blocks as usize) * bs];
    let stride = usize::from(sb.desc_size);
    for (i, gs) in groups.iter_mut().enumerate() {
        let encoded = gs.encode_desc(sb);
        gdt_bytes[i * stride..(i + 1) * stride].copy_from_slice(encoded);
    }
    for g in 0..new_groups {
        if sb.has_backup(g) {
            let gdt_start = sb.group_base(g) + 1;
            for b in 0..new_gdt_blocks as usize {
                block_writes.insert(
                    gdt_start + b as u64,
                    gdt_bytes[b * bs..(b + 1) * bs].to_vec(),
                );
            }
        }
    }

    let new_overhead = if sb.overhead_blocks != 0 {
        sb.overhead_blocks.saturating_add(added_overhead as u32)
    } else {
        0
    };
    let primary_sb = sb.build_sb_bytes(&SbUpdate {
        block_group_nr: 0,
        new_block_count,
        new_inodes_count: new_inodes,
        new_free_blocks: total_free_blocks,
        new_free_inodes: total_free_inodes,
        new_r_blocks: sb.reserved_blocks,
        new_reserved_gdt,
        new_overhead_blocks: new_overhead,
    });
    let mut backup_sbs = Vec::new();
    for g in 1..new_groups {
        if sb.has_backup(g) {
            let b_sb = sb.build_sb_bytes(&SbUpdate {
                block_group_nr: g as u16,
                new_block_count,
                new_inodes_count: new_inodes,
                new_free_blocks: total_free_blocks,
                new_free_inodes: total_free_inodes,
                new_r_blocks: sb.reserved_blocks,
                new_reserved_gdt,
                new_overhead_blocks: new_overhead,
            });
            backup_sbs.push((sb.group_base(g), b_sb));
        }
    }

    Ok(PreparedOp {
        plan: ResizePlan {
            filesystem: sb.filesystem_name(),
            direction: "grow",
            current_bytes: sb.block_count * unit,
            target_bytes: new_block_count * unit,
            min_bytes: min_bytes.min(sb.block_count * unit),
            max_bytes,
            unit_bytes: unit,
            relocated_units: 0,
            relocated_inodes: 0,
            affected_files: Vec::new(),
            warnings,
        },
        data_copies: Vec::new(),
        block_writes,
        zero_ranges,
        backup_sbs,
        primary_sb: Some(primary_sb),
        grow_target_len: Some(new_block_count * unit),
    })
}

/// Plan an offline Ext2/Ext3/Ext4 resize without modifying the image or device (0 bytes written).
pub(crate) fn plan_ext(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let (_bs, op) = prepare_resize(path, offset, current_len, target_len)?;
    Ok(op.plan)
}

/// Execute an offline Ext2/Ext3/Ext4 resize after running all read-only validation checks.
pub(crate) fn apply_ext(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let (bs, op) = prepare_resize(path, offset, current_len, target_len)?;
    op.execute(path, offset, current_len, bs)
}
