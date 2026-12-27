//! Pure-Rust mount-free writer for Ext2, Ext3, and Ext4 volumes (`put`, `mkdir`, `rm`).
//!
//! Built solely from public Linux kernel Ext4 on-disk format documentation.
//! Refuses dirty journals (`DIRTY_FILESYSTEM`), inline_data, encrypt, bigalloc, meta_bg,
//! compression, MMP, ea_inode, verity, external journals, and htree-indexed target directories
//! honestly with exit code 20.
//!
//! Preserves `ext4_dir_entry_tail` `-12` CRC32C checksums, updates extent trees (including
//! depth-1/depth-2 splits when fragmented) or classic direct/indirect blocks, updates group
//! bitmaps and `bg_itable_unused`, recalculates all `metadata_csum` CRC32C checksums, and
//! mirrors updated group descriptors and superblocks to all backup copies.

use super::{FsOp, FsWritePlan, format_fs_path};
use crate::error::{Error, Result};
use crate::fs_ext::{kernel_crc16, kernel_crc32c, layout::*};
use crate::part_resize::SliceIo;
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const SB_FREE_BLOCKS_LO: usize = 0x0c;
const SB_FREE_INODES: usize = 0x10;
const SB_WTIME: usize = 0x30;
const SB_WTIME_HI: usize = 0x120;
const SB_FIRST_INO: usize = 0x54;
const SB_FREE_BLOCKS_HI: usize = 0x158;
const SB_CHECKSUM_TYPE: usize = 0x175;
const SB_BACKUP_GROUPS: usize = 0x24c;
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

const I_ATIME: usize = 0x08;
const I_CTIME: usize = 0x0c;
const I_MTIME: usize = 0x10;
const I_DTIME: usize = 0x14;
const I_GID: usize = 0x18;
const I_BLOCKS_LO: usize = 0x1c;
const I_FILE_ACL_LO: usize = 0x68;
const I_SIZE_HI: usize = 0x6c;
const I_BLOCKS_HI: usize = 0x74;
const I_FILE_ACL_HI: usize = 0x76;
const I_CHECKSUM_LO: usize = 0x7c;
const I_CHECKSUM_HI: usize = 0x82;
const I_CRTIME: usize = 0x90;

const EXT4_VALID_FS: u16 = 0x0001;
const EXT4_ERROR_FS: u16 = 0x0002;
const EXT4_ORPHAN_FS: u16 = 0x0004;

const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;
const EXT4_BG_INODE_ZEROED: u16 = 0x0004;

const COMPAT_HAS_JOURNAL: u32 = 0x0004;
const COMPAT_SPARSE_SUPER2: u32 = 0x0200;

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
const RO_COMPAT_LARGE_FILE: u32 = 0x0002;
const RO_COMPAT_HUGE_FILE: u32 = 0x0008;
const RO_COMPAT_GDT_CSUM: u32 = 0x0010;
const RO_COMPAT_BIGALLOC: u32 = 0x0200;
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
const RO_COMPAT_REPLICA: u32 = 0x0800;
const RO_COMPAT_VERITY: u32 = 0x8000;
const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x10000;

const EXT4_INDEX_FL: u32 = 0x0000_1000;
const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;

const EXT4_EXTENT_MAGIC: u16 = 0xf30a;
const EXT4_XATTR_MAGIC: u32 = 0xea02_0000;
const MAX_INIT_EXTENT_LEN: u64 = 32768;

const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const MODE_REG: u16 = 0o100644;
const MODE_DIR: u16 = 0o040755;

fn refuse(code: &str, detail: impl std::fmt::Display) -> Error {
    Error::Invalid(format!("{code}: {detail}"))
}

fn put16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn get_bit(bm: &[u8], bit: usize) -> bool {
    bm.get(bit / 8)
        .is_some_and(|&b| (b & (1 << (bit % 8))) != 0)
}

fn set_bit(bm: &mut [u8], bit: usize, on: bool) {
    if let Some(b) = bm.get_mut(bit / 8) {
        let mask = 1u8 << (bit % 8);
        if on {
            *b |= mask;
        } else {
            *b &= !mask;
        }
    }
}

fn pad_bitmap(bm: &mut [u8], valid_bits: usize) {
    let total_bits = bm.len() * 8;
    for bit in valid_bits..total_bits {
        set_bit(bm, bit, true);
    }
}

#[derive(Clone)]
struct ExtSb {
    raw: [u8; SUPER_SIZE],
    block_size: u32,
    block_count: u64,
    free_blocks: u64,
    free_inodes: u32,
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
    backup_groups: [u32; 2],
    compat: u32,
    incompat: u32,
    ro_compat: u32,
    uuid: [u8; 16],
    csum_seed: u32,
    want_extra_isize: u16,
}

impl ExtSb {
    fn parse(io: &mut SliceIo, slice_len: u64) -> Result<Self> {
        if slice_len < SUPER_OFFSET + SUPER_SIZE as u64 {
            return Err(Error::Invalid("volume too small for Ext superblock".into()));
        }
        let raw_vec = io.read_vec(SUPER_OFFSET, SUPER_SIZE)?;
        let raw: [u8; SUPER_SIZE] = raw_vec
            .try_into()
            .map_err(|_| Error::Invalid("truncated Ext superblock".into()))?;
        if le16(&raw, MAGIC)? != 0xef53 {
            return Err(Error::Invalid("missing Ext magic".into()));
        }
        let compat = le32(&raw, COMPAT)?;
        let incompat = le32(&raw, INCOMPAT)?;
        let ro_compat = le32(&raw, RO_COMPAT)?;
        let state = le16(&raw, STATE)?;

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

        let ext_journal = incompat & INCOMPAT_JOURNAL_DEV != 0
            || le32(&raw, JOURNAL_DEV)? != 0
            || field::<16>(&raw, JOURNAL_UUID)? != [0; 16];
        if ext_journal {
            return Err(refuse(
                "UNSUPPORTED_FEATURE",
                "external journal devices are not supported for write",
            ));
        }
        for (cond, name) in [
            (incompat & INCOMPAT_INLINE_DATA != 0, "inline_data"),
            (incompat & INCOMPAT_ENCRYPT != 0, "encrypt"),
            (ro_compat & RO_COMPAT_BIGALLOC != 0, "bigalloc"),
            (incompat & INCOMPAT_COMPRESSION != 0, "compression"),
            (incompat & INCOMPAT_META_BG != 0, "meta_bg"),
            (incompat & INCOMPAT_MMP != 0, "mmp"),
            (incompat & INCOMPAT_EA_INODE != 0, "ea_inode"),
            (ro_compat & RO_COMPAT_REPLICA != 0, "replica"),
            (ro_compat & RO_COMPAT_VERITY != 0, "verity"),
        ] {
            if cond {
                return Err(refuse(
                    "UNSUPPORTED_FEATURE",
                    format!("Ext feature '{name}' is not supported for mount-free write"),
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
                "unsupported Ext metadata checksum type",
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
        let free_blocks = (if wide {
            u64::from(le32(&raw, SB_FREE_BLOCKS_HI)?) << 32
        } else {
            0
        }) | u64::from(le32(&raw, SB_FREE_BLOCKS_LO)?);
        let free_inodes = le32(&raw, SB_FREE_INODES)?;
        let first_data_block = le32(&raw, FIRST_DATA)?;
        let blocks_per_group = le32(&raw, BLOCKS_PER_GROUP)?;
        let inodes_per_group = le32(&raw, INODES_PER_GROUP)?;
        let inodes = le32(&raw, INODES)?;
        let rev_level = le32(&raw, REVISION)?;
        let inode_size = if rev_level == 0 {
            128
        } else {
            le16(&raw, INODE_SIZE)?
        };
        let desc_size = if wide { le16(&raw, DESC_SIZE)? } else { 32 };
        if blocks_per_group == 0
            || inodes_per_group == 0
            || block_count <= u64::from(first_data_block)
            || block_count > slice_len / u64::from(block_size)
        {
            return Err(Error::Invalid(
                "invalid Ext geometry or truncated image".into(),
            ));
        }
        let groups =
            (block_count - u64::from(first_data_block)).div_ceil(u64::from(blocks_per_group));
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
        let want_extra_isize = if inode_size > 128 {
            le16(&raw, 0x15e)?.max(32).min(inode_size - 128)
        } else {
            0
        };
        Ok(Self {
            raw,
            block_size,
            block_count,
            free_blocks,
            free_inodes,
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
            backup_groups: [
                le32(&raw, SB_BACKUP_GROUPS)?,
                le32(&raw, SB_BACKUP_GROUPS + 4)?,
            ],
            compat,
            incompat,
            ro_compat,
            uuid,
            csum_seed,
            want_extra_isize,
        })
    }

    fn fs_name(&self) -> &'static str {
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
    fn has_extents(&self) -> bool {
        self.incompat & INCOMPAT_EXTENTS != 0
    }
    fn has_huge_file(&self) -> bool {
        self.ro_compat & RO_COMPAT_HUGE_FILE != 0
    }
    fn has_large_file(&self) -> bool {
        self.ro_compat & RO_COMPAT_LARGE_FILE != 0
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

    fn group_base(&self, group: u64) -> u64 {
        u64::from(self.first_data_block) + group * u64::from(self.blocks_per_group)
    }

    fn group_blocks(&self, group: u64) -> u64 {
        self.block_count
            .saturating_sub(self.group_base(group))
            .min(u64::from(self.blocks_per_group))
    }

    fn group_of_block(&self, block: u64) -> Result<(u64, usize)> {
        if block < u64::from(self.first_data_block) || block >= self.block_count {
            return Err(Error::Invalid(format!("Ext block {block} out of range")));
        }
        let rel = block - u64::from(self.first_data_block);
        let per = u64::from(self.blocks_per_group);
        Ok((rel / per, (rel % per) as usize))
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

    fn i_blocks_unit(&self, flags: u32) -> u64 {
        if self.has_huge_file() && flags & EXT4_HUGE_FILE_FL != 0 {
            1
        } else {
            u64::from(self.block_size / 512)
        }
    }

    fn set_i_blocks(&self, inode: &mut [u8], blocks_512: u64) -> Result<()> {
        if !self.has_huge_file() && blocks_512 > u64::from(u32::MAX) {
            return Err(Error::Invalid("inode i_blocks overflow".into()));
        }
        put32(inode, I_BLOCKS_LO, blocks_512 as u32);
        if self.has_huge_file() {
            put16(inode, I_BLOCKS_HI, (blocks_512 >> 32) as u16);
        }
        Ok(())
    }

    fn inode_size_of(&self, inode: &[u8], mode: u16) -> Result<u64> {
        let lo = u64::from(le32(inode, I_SIZE_LO)?);
        if mode & 0xf000 == 0x8000 && (self.has_large_file() || self.has_huge_file()) {
            let hi = u64::from(le32(inode, I_SIZE_HI)?);
            Ok((hi << 32) | lo)
        } else {
            Ok(lo)
        }
    }

    fn bitmap_csum(&self, bitmap: &[u8], bits: u32) -> u32 {
        let bytes = bits.div_ceil(8) as usize;
        kernel_crc32c(self.csum_seed, &bitmap[..bytes])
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
            put16(inode, I_CHECKSUM_HI, (sum >> 16) as u16);
        } else {
            sum = kernel_crc32c(sum, &inode[I_CHECKSUM_LO + 2..]);
        }
        put16(inode, I_CHECKSUM_LO, (sum & 0xffff) as u16);
        Ok(())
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
        sum = kernel_crc32c(sum, &block[..tail]);
        let end = block.len();
        block[end - 4..end].copy_from_slice(&sum.to_le_bytes());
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
        put32(block, 0x10, sum);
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
            put16(gd, BG_CHECKSUM, (sum & 0xffff) as u16);
        } else if self.has_gdt_csum() {
            let mut sum = kernel_crc16(u16::MAX, &self.uuid);
            sum = kernel_crc16(sum, &g);
            sum = kernel_crc16(sum, &gd[..BG_CHECKSUM]);
            if self.wide() && gd.len() > BG_CHECKSUM + 2 {
                sum = kernel_crc16(sum, &gd[BG_CHECKSUM + 2..]);
            }
            put16(gd, BG_CHECKSUM, sum);
        }
    }

    fn encode_sb(&self, group_nr: u16, wtime: u64) -> [u8; SUPER_SIZE] {
        let mut sb = self.raw;
        put32(&mut sb, SB_FREE_BLOCKS_LO, self.free_blocks as u32);
        put32(&mut sb, SB_FREE_INODES, self.free_inodes);
        put32(&mut sb, SB_WTIME, wtime as u32);
        if self.rev_level >= 1 {
            sb[SB_WTIME_HI] = (wtime >> 32) as u8;
        }
        put16(&mut sb, BLOCK_GROUP_NR, group_nr);
        if self.wide() {
            put32(&mut sb, SB_FREE_BLOCKS_HI, (self.free_blocks >> 32) as u32);
        }
        if self.has_metadata_csum() {
            let sum = kernel_crc32c(u32::MAX, &sb[..SB_CHECKSUM]);
            put32(&mut sb, SB_CHECKSUM, sum);
        }
        sb
    }
}

#[derive(Clone)]
struct Group {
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
    gd_dirty: bool,
    zero_itable_range: Option<(u32, u32)>, // [start_idx, end_idx_excl)
}

impl Group {
    fn load(io: &mut SliceIo, sb: &ExtSb, number: u64) -> Result<Self> {
        let gdt_start = (u64::from(sb.first_data_block) + 1) * u64::from(sb.block_size);
        let stride = usize::from(sb.desc_size);
        let raw = io.read_vec(gdt_start + number * stride as u64, stride)?;
        let addr = |off: usize| -> Result<u64> {
            let hi = if stride >= 64 {
                u64::from(le32(&raw, off + BG_HIGH_DELTA)?) << 32
            } else {
                0
            };
            Ok(hi | u64::from(le32(&raw, off)?))
        };
        let cnt = |lo: usize, hi: usize| -> Result<u32> {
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
            pad_bitmap(&mut b, sb.group_blocks(number) as usize);
            b
        } else {
            io.read_vec(block_bitmap_blk * u64::from(sb.block_size), bs)?
        };
        let ib = if flags & EXT4_BG_INODE_UNINIT != 0 {
            let mut b = vec![0u8; bs];
            pad_bitmap(&mut b, sb.inodes_per_group as usize);
            b
        } else {
            io.read_vec(inode_bitmap_blk * u64::from(sb.block_size), bs)?
        };
        Ok(Self {
            number,
            block_bitmap_blk,
            inode_bitmap_blk,
            inode_table_blk,
            free_blocks: cnt(BG_FREE_BLOCKS_LO, BG_FREE_BLOCKS_HI)?,
            free_inodes: cnt(BG_FREE_INODES_LO, BG_FREE_INODES_HI)?,
            used_dirs: cnt(BG_USED_DIRS_LO, BG_USED_DIRS_HI)?,
            itable_unused: cnt(BG_ITABLE_UNUSED_LO, BG_ITABLE_UNUSED_HI)?,
            flags,
            raw,
            bb,
            ib,
            bb_dirty: false,
            ib_dirty: false,
            gd_dirty: false,
            zero_itable_range: None,
        })
    }

    fn encode_gd(&mut self, sb: &ExtSb) -> &[u8] {
        let put_cnt = |buf: &mut [u8], lo: usize, hi: usize, val: u32| {
            put16(buf, lo, val as u16);
            if buf.len() >= 64 {
                put16(buf, hi, (val >> 16) as u16);
            }
        };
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
        put16(&mut self.raw, BG_FLAGS, self.flags);
        if sb.has_metadata_csum() {
            if self.bb_dirty {
                let c = sb.bitmap_csum(&self.bb, sb.blocks_per_group);
                put16(&mut self.raw, BG_BLOCK_BITMAP_CSUM_LO, c as u16);
                if self.raw.len() >= 64 {
                    put16(&mut self.raw, BG_BLOCK_BITMAP_CSUM_HI, (c >> 16) as u16);
                }
            }
            if self.ib_dirty {
                let c = sb.bitmap_csum(&self.ib, sb.inodes_per_group);
                put16(&mut self.raw, BG_INODE_BITMAP_CSUM_LO, c as u16);
                if self.raw.len() >= 64 {
                    put16(&mut self.raw, BG_INODE_BITMAP_CSUM_HI, (c >> 16) as u16);
                }
            }
        }
        sb.update_gd_csum(self.number, &mut self.raw);
        &self.raw
    }
}

struct ExtState {
    sb: ExtSb,
    groups: Vec<Group>,
    block_cache: BTreeMap<u64, Vec<u8>>,
    inode_cache: BTreeMap<u32, Vec<u8>>,
    dirty_blocks: BTreeSet<u64>,
    dirty_inodes: BTreeSet<u32>,
}

type ExtentMap = (Vec<(u64, u64, u32)>, Vec<u64>);

struct IndirectWalk<'a> {
    io: &'a mut SliceIo,
    ptrs_per: usize,
    out: &'a mut Vec<(u64, u64, u32)>,
    metas: &'a mut Vec<u64>,
}

struct FreshInodeSpec<'a> {
    generation: u32,
    mode: u16,
    links: u16,
    size: u64,
    blocks_512: u64,
    i_block: &'a [u8; 60],
    now: i64,
}

impl ExtState {
    fn load(io: &mut SliceIo, slice_len: u64) -> Result<Self> {
        let sb = ExtSb::parse(io, slice_len)?;
        let mut groups = Vec::with_capacity(sb.groups as usize);
        for g in 0..sb.groups {
            groups.push(Group::load(io, &sb, g)?);
        }
        Ok(Self {
            sb,
            groups,
            block_cache: BTreeMap::new(),
            inode_cache: BTreeMap::new(),
            dirty_blocks: BTreeSet::new(),
            dirty_inodes: BTreeSet::new(),
        })
    }

    fn read_block(&mut self, io: &mut SliceIo, block: u64) -> Result<Vec<u8>> {
        if let Some(b) = self.block_cache.get(&block) {
            return Ok(b.clone());
        }
        let bs = u64::from(self.sb.block_size);
        let buf = io.read_vec(block * bs, self.sb.block_size as usize)?;
        self.block_cache.insert(block, buf.clone());
        Ok(buf)
    }

    fn write_block(&mut self, block: u64, data: Vec<u8>) {
        self.block_cache.insert(block, data);
        self.dirty_blocks.insert(block);
    }

    fn inode_offset(&self, ino: u32) -> Result<(u64, u32, u64)> {
        if ino == 0 || ino > self.sb.inodes {
            return Err(Error::Invalid(format!("inode {ino} out of range")));
        }
        let g = u64::from((ino - 1) / self.sb.inodes_per_group);
        let local = (ino - 1) % self.sb.inodes_per_group;
        let off = self.groups[g as usize].inode_table_blk * u64::from(self.sb.block_size)
            + u64::from(local) * u64::from(self.sb.inode_size);
        Ok((g, local, off))
    }

    fn read_inode(&mut self, io: &mut SliceIo, ino: u32) -> Result<Vec<u8>> {
        if let Some(i) = self.inode_cache.get(&ino) {
            return Ok(i.clone());
        }
        let (_, _, off) = self.inode_offset(ino)?;
        let buf = io.read_vec(off, self.sb.inode_size as usize)?;
        self.inode_cache.insert(ino, buf.clone());
        Ok(buf)
    }

    fn write_inode(&mut self, ino: u32, mut data: Vec<u8>) -> Result<()> {
        self.sb.update_inode_csum(ino, &mut data)?;
        self.inode_cache.insert(ino, data);
        self.dirty_inodes.insert(ino);
        Ok(())
    }

    fn alloc_blocks(&mut self, count: usize, prefer_group: u64) -> Result<Vec<u64>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        if (self.sb.free_blocks as usize) < count {
            return Err(refuse(
                "INSUFFICIENT_SPACE",
                format!(
                    "need {count} free Ext block(s), only {} available",
                    self.sb.free_blocks
                ),
            ));
        }
        let ng = self.groups.len();
        let start = (prefer_group as usize).min(ng.saturating_sub(1));
        let mut out = Vec::with_capacity(count);
        for offset in 0..ng {
            let gi = (start + offset) % ng;
            if self.groups[gi].free_blocks == 0 {
                continue;
            }
            let g_blocks = self.sb.group_blocks(gi as u64) as usize;
            let base = self.sb.group_base(gi as u64);
            let grp = &mut self.groups[gi];
            for bit in 0..g_blocks {
                if !get_bit(&grp.bb, bit) {
                    set_bit(&mut grp.bb, bit, true);
                    grp.flags &= !EXT4_BG_BLOCK_UNINIT;
                    grp.free_blocks = grp.free_blocks.saturating_sub(1);
                    grp.bb_dirty = true;
                    grp.gd_dirty = true;
                    self.sb.free_blocks = self.sb.free_blocks.saturating_sub(1);
                    out.push(base + bit as u64);
                    if out.len() == count {
                        return Ok(out);
                    }
                }
            }
        }
        Err(refuse(
            "INSUFFICIENT_SPACE",
            format!("need {count} free Ext block(s), found only {}", out.len()),
        ))
    }

    fn free_block(&mut self, block: u64) -> Result<()> {
        if block == 0 {
            return Ok(());
        }
        let (g, bit) = self.sb.group_of_block(block)?;
        let grp = &mut self.groups[g as usize];
        if get_bit(&grp.bb, bit) {
            set_bit(&mut grp.bb, bit, false);
            grp.free_blocks = grp.free_blocks.saturating_add(1);
            grp.bb_dirty = true;
            grp.gd_dirty = true;
            self.sb.free_blocks = self.sb.free_blocks.saturating_add(1);
        }
        Ok(())
    }

    fn alloc_inode(&mut self, prefer_group: u64, is_dir: bool) -> Result<u32> {
        if self.sb.free_inodes == 0 {
            return Err(refuse("INSUFFICIENT_SPACE", "no free Ext inodes left"));
        }
        let ng = self.groups.len();
        let start = (prefer_group as usize).min(ng.saturating_sub(1));
        for offset in 0..ng {
            let gi = (start + offset) % ng;
            if self.groups[gi].free_inodes == 0 {
                continue;
            }
            let min_bit = if gi == 0 {
                (self.sb.first_ino - 1) as usize
            } else {
                0
            };
            let ipg = self.sb.inodes_per_group as usize;
            let grp = &mut self.groups[gi];
            for bit in min_bit..ipg {
                if !get_bit(&grp.ib, bit) {
                    set_bit(&mut grp.ib, bit, true);
                    let was_uninit = grp.flags & EXT4_BG_INODE_UNINIT != 0;
                    grp.flags &= !EXT4_BG_INODE_UNINIT;
                    let used_high = self.sb.inodes_per_group.saturating_sub(grp.itable_unused);
                    let need_high = (bit as u32) + 1;
                    if was_uninit {
                        grp.zero_itable_range = Some((0, self.sb.inodes_per_group));
                        grp.flags |= EXT4_BG_INODE_ZEROED;
                        grp.itable_unused = self.sb.inodes_per_group.saturating_sub(need_high);
                    } else if need_high > used_high {
                        let range = grp.zero_itable_range.unwrap_or((used_high, need_high));
                        grp.zero_itable_range =
                            Some((range.0.min(used_high), range.1.max(need_high)));
                        grp.itable_unused = self.sb.inodes_per_group.saturating_sub(need_high);
                    }
                    grp.free_inodes = grp.free_inodes.saturating_sub(1);
                    if is_dir {
                        grp.used_dirs = grp.used_dirs.saturating_add(1);
                    }
                    grp.ib_dirty = true;
                    grp.gd_dirty = true;
                    self.sb.free_inodes = self.sb.free_inodes.saturating_sub(1);
                    return Ok((gi as u32) * self.sb.inodes_per_group + (bit as u32) + 1);
                }
            }
        }
        Err(refuse("INSUFFICIENT_SPACE", "no free Ext inodes found"))
    }

    fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<()> {
        let (g, local, _) = self.inode_offset(ino)?;
        let grp = &mut self.groups[g as usize];
        if get_bit(&grp.ib, local as usize) {
            set_bit(&mut grp.ib, local as usize, false);
            grp.free_inodes = grp.free_inodes.saturating_add(1);
            if is_dir {
                grp.used_dirs = grp.used_dirs.saturating_sub(1);
            }
            grp.ib_dirty = true;
            grp.gd_dirty = true;
            self.sb.free_inodes = self.sb.free_inodes.saturating_add(1);
        }
        Ok(())
    }

    fn read_mapping(&mut self, io: &mut SliceIo, inode: &[u8]) -> Result<ExtentMap> {
        let flags = le32(inode, I_FLAGS)?;
        if flags & EXT4_INLINE_DATA_FL != 0 {
            return Err(refuse("UNSUPPORTED_FEATURE", "inode uses inline_data"));
        }
        if flags & EXT4_ENCRYPT_FL != 0 {
            return Err(refuse("UNSUPPORTED_FEATURE", "inode is encrypted"));
        }
        let mut data_extents = Vec::new();
        let mut meta_blocks = Vec::new();
        if flags & EXT4_EXTENTS_FL != 0 {
            let root: [u8; 60] = inode[I_BLOCK..I_BLOCK + 60]
                .try_into()
                .map_err(|_| Error::Invalid("truncated extent root".into()))?;
            self.walk_extents(io, &root, &mut data_extents, &mut meta_blocks)?;
        } else {
            let mut blocks = Vec::new();
            let ptrs_per = (self.sb.block_size / 4) as usize;
            for i in 0..12 {
                let p = u64::from(le32(inode, I_BLOCK + i * 4)?);
                if p != 0 {
                    blocks.push((i as u64, p, 1u32));
                }
            }
            let mut ctx = IndirectWalk {
                io,
                ptrs_per,
                out: &mut blocks,
                metas: &mut meta_blocks,
            };
            let ind = u64::from(le32(inode, I_BLOCK + 12 * 4)?);
            if ind != 0 {
                walk_indirect(self, &mut ctx, ind, 1, 12)?;
            }
            let dind = u64::from(le32(inode, I_BLOCK + 13 * 4)?);
            if dind != 0 {
                walk_indirect(self, &mut ctx, dind, 2, 12 + ptrs_per as u64)?;
            }
            let tind = u64::from(le32(inode, I_BLOCK + 14 * 4)?);
            if tind != 0 {
                walk_indirect(
                    self,
                    &mut ctx,
                    tind,
                    3,
                    12 + ptrs_per as u64 + (ptrs_per as u64).pow(2),
                )?;
            }
            data_extents = blocks;
        }
        data_extents.sort_by_key(|e| e.0);
        Ok((data_extents, meta_blocks))
    }

    fn walk_extents(
        &mut self,
        io: &mut SliceIo,
        node: &[u8],
        out: &mut Vec<(u64, u64, u32)>,
        metas: &mut Vec<u64>,
    ) -> Result<()> {
        if le16(node, 0)? != EXT4_EXTENT_MAGIC {
            return Err(Error::Invalid("bad extent header magic".into()));
        }
        let entries = usize::from(le16(node, 2)?);
        let max = usize::from(le16(node, 4)?);
        let depth = le16(node, 6)?;
        if entries > max || 12 + entries * 12 > node.len() {
            return Err(Error::Invalid("corrupt extent header".into()));
        }
        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                let logical = u64::from(le32(node, off)?);
                let raw_len = le16(node, off + 4)?;
                let len = u32::from(if raw_len > 32768 {
                    raw_len - 32768
                } else {
                    raw_len
                });
                let hi = u64::from(le16(node, off + 6)?);
                let lo = u64::from(le32(node, off + 8)?);
                let phys = (hi << 32) | lo;
                if len > 0 {
                    out.push((logical, phys, len));
                }
            }
        } else {
            for i in 0..entries {
                let off = 12 + i * 12;
                let lo = u64::from(le32(node, off + 4)?);
                let hi = u64::from(le16(node, off + 8)?);
                let child_blk = (hi << 32) | lo;
                metas.push(child_blk);
                let child = self.read_block(io, child_blk)?;
                self.walk_extents(io, &child, out, metas)?;
            }
        }
        Ok(())
    }

    /// Build a fresh extent tree (depth 0, 1, or 2) for `phys_blocks` mapped sequentially at 0..N.
    fn build_extent_tree(
        &mut self,
        owner_ino: u32,
        owner_gen: u32,
        phys_blocks: &[u64],
        prefer_group: u64,
    ) -> Result<([u8; 60], Vec<u64>)> {
        let mut runs: Vec<(u32, u64, u16)> = Vec::new();
        for (i, &p) in phys_blocks.iter().enumerate() {
            let logical = i as u32;
            if let Some(last) = runs.last_mut()
                && logical == last.0 + u32::from(last.2)
                && p == last.1 + u64::from(last.2)
                && u64::from(last.2) < MAX_INIT_EXTENT_LEN
            {
                last.2 += 1;
            } else {
                runs.push((logical, p, 1));
            }
        }

        let mut root = [0u8; 60];
        let mut meta_blocks = Vec::new();
        if runs.len() <= 4 {
            put16(&mut root, 0, EXT4_EXTENT_MAGIC);
            put16(&mut root, 2, runs.len() as u16);
            put16(&mut root, 4, 4);
            put16(&mut root, 6, 0);
            for (i, &(logical, phys, len)) in runs.iter().enumerate() {
                let off = 12 + i * 12;
                put32(&mut root, off, logical);
                put16(&mut root, off + 4, len);
                put16(&mut root, off + 6, (phys >> 32) as u16);
                put32(&mut root, off + 8, phys as u32);
            }
            return Ok((root, meta_blocks));
        }

        let bs = self.sb.block_size as usize;
        let tail = if self.sb.has_metadata_csum() { 4 } else { 0 };
        let max_per_block = (bs - 12 - tail) / 12;

        // Build depth-0 leaf blocks.
        let mut level: Vec<(u32, u64)> = Vec::new();
        for chunk in runs.chunks(max_per_block) {
            let blk = self.alloc_blocks(1, prefer_group)?[0];
            meta_blocks.push(blk);
            let mut buf = vec![0u8; bs];
            put16(&mut buf, 0, EXT4_EXTENT_MAGIC);
            put16(&mut buf, 2, chunk.len() as u16);
            put16(&mut buf, 4, max_per_block as u16);
            put16(&mut buf, 6, 0);
            for (i, &(logical, phys, len)) in chunk.iter().enumerate() {
                let off = 12 + i * 12;
                put32(&mut buf, off, logical);
                put16(&mut buf, off + 4, len);
                put16(&mut buf, off + 6, (phys >> 32) as u16);
                put32(&mut buf, off + 8, phys as u32);
            }
            self.sb
                .update_extent_block_csum(owner_ino, owner_gen, &mut buf);
            self.write_block(blk, buf);
            level.push((chunk[0].0, blk));
        }

        let mut depth = 1u16;
        while level.len() > 4 {
            let mut next_level = Vec::new();
            for chunk in level.chunks(max_per_block) {
                let blk = self.alloc_blocks(1, prefer_group)?[0];
                meta_blocks.push(blk);
                let mut buf = vec![0u8; bs];
                put16(&mut buf, 0, EXT4_EXTENT_MAGIC);
                put16(&mut buf, 2, chunk.len() as u16);
                put16(&mut buf, 4, max_per_block as u16);
                put16(&mut buf, 6, depth);
                for (i, &(logical, child_blk)) in chunk.iter().enumerate() {
                    let off = 12 + i * 12;
                    put32(&mut buf, off, logical);
                    put32(&mut buf, off + 4, child_blk as u32);
                    put16(&mut buf, off + 8, (child_blk >> 32) as u16);
                }
                self.sb
                    .update_extent_block_csum(owner_ino, owner_gen, &mut buf);
                self.write_block(blk, buf);
                next_level.push((chunk[0].0, blk));
            }
            level = next_level;
            depth += 1;
            if depth > 5 {
                return Err(refuse(
                    "INSUFFICIENT_SPACE",
                    "extent tree exceeds max depth",
                ));
            }
        }

        put16(&mut root, 0, EXT4_EXTENT_MAGIC);
        put16(&mut root, 2, level.len() as u16);
        put16(&mut root, 4, 4);
        put16(&mut root, 6, depth);
        for (i, &(logical, child_blk)) in level.iter().enumerate() {
            let off = 12 + i * 12;
            put32(&mut root, off, logical);
            put32(&mut root, off + 4, child_blk as u32);
            put16(&mut root, off + 8, (child_blk >> 32) as u16);
        }
        Ok((root, meta_blocks))
    }

    fn build_indirect_blocks(
        &mut self,
        phys_blocks: &[u64],
        prefer_group: u64,
    ) -> Result<([u8; 60], Vec<u64>)> {
        let mut i_block = [0u8; 60];
        let mut metas = Vec::new();
        let ptrs_per = (self.sb.block_size / 4) as usize;
        let bs = self.sb.block_size as usize;

        for (i, &p) in phys_blocks.iter().take(12).enumerate() {
            put32(&mut i_block, i * 4, p as u32);
        }
        if phys_blocks.len() <= 12 {
            return Ok((i_block, metas));
        }
        let rest = &phys_blocks[12..];
        let ind_slice = &rest[..rest.len().min(ptrs_per)];
        let ind_blk = self.alloc_blocks(1, prefer_group)?[0];
        metas.push(ind_blk);
        let mut buf = vec![0u8; bs];
        for (i, &p) in ind_slice.iter().enumerate() {
            put32(&mut buf, i * 4, p as u32);
        }
        self.write_block(ind_blk, buf);
        put32(&mut i_block, 12 * 4, ind_blk as u32);
        if rest.len() <= ptrs_per {
            return Ok((i_block, metas));
        }

        let rest2 = &rest[ptrs_per..];
        if rest2.len() > ptrs_per * ptrs_per {
            return Err(refuse(
                "INSUFFICIENT_SPACE",
                "file exceeds double-indirect Ext2/Ext3 limit",
            ));
        }
        let dind_blk = self.alloc_blocks(1, prefer_group)?[0];
        metas.push(dind_blk);
        let mut dbuf = vec![0u8; bs];
        for (gi, chunk) in rest2.chunks(ptrs_per).enumerate() {
            let l1 = self.alloc_blocks(1, prefer_group)?[0];
            metas.push(l1);
            let mut l1buf = vec![0u8; bs];
            for (i, &p) in chunk.iter().enumerate() {
                put32(&mut l1buf, i * 4, p as u32);
            }
            self.write_block(l1, l1buf);
            put32(&mut dbuf, gi * 4, l1 as u32);
        }
        self.write_block(dind_blk, dbuf);
        put32(&mut i_block, 13 * 4, dind_blk as u32);
        Ok((i_block, metas))
    }

    fn flush(&mut self, io: &mut SliceIo) -> Result<()> {
        let bs = u64::from(self.sb.block_size);
        let now = Utc::now().timestamp().max(0) as u64;

        // 1. Zero newly uncovered inode table ranges BEFORE writing modified inodes.
        for grp in &self.groups {
            if let Some((start_idx, end_idx)) = grp.zero_itable_range {
                let zeros = vec![0u8; self.sb.inode_size as usize];
                for idx in start_idx..end_idx {
                    let off =
                        grp.inode_table_blk * bs + u64::from(idx) * u64::from(self.sb.inode_size);
                    io.write_at(off, &zeros)?;
                }
            }
        }

        // 2. Write dirty data / extent / indirect / directory blocks.
        for &blk in &self.dirty_blocks {
            if let Some(buf) = self.block_cache.get(&blk) {
                io.write_at(blk * bs, buf)?;
            }
        }

        // 3. Write dirty inodes.
        for &ino in &self.dirty_inodes {
            let (_, _, off) = self.inode_offset(ino)?;
            if let Some(buf) = self.inode_cache.get(&ino) {
                io.write_at(off, buf)?;
            }
        }

        // 4. Write dirty block/inode bitmaps.
        for grp in &self.groups {
            if grp.bb_dirty {
                io.write_at(grp.block_bitmap_blk * bs, &grp.bb)?;
            }
            if grp.ib_dirty {
                io.write_at(grp.inode_bitmap_blk * bs, &grp.ib)?;
            }
        }

        // 5. Write dirty group descriptors to primary GDT and all backup GDT copies.
        let stride = usize::from(self.sb.desc_size);
        let backup_groups: Vec<u64> = (0..self.sb.groups)
            .filter(|&g| self.sb.has_backup(g))
            .collect();
        for grp in &mut self.groups {
            if grp.gd_dirty {
                let gd = grp.encode_gd(&self.sb).to_vec();
                for &bg in &backup_groups {
                    let gdt_blk = self.sb.group_base(bg) + 1;
                    io.write_at(gdt_blk * bs + grp.number * stride as u64, &gd)?;
                }
            }
        }

        // 6. Write primary and backup superblocks.
        for &bg in &backup_groups {
            let sb_bytes = self.sb.encode_sb(bg as u16, now);
            let off = if bg == 0 {
                SUPER_OFFSET
            } else {
                self.sb.group_base(bg) * bs
            };
            io.write_at(off, &sb_bytes)?;
        }

        io.sync()?;
        Ok(())
    }
}

fn walk_indirect(
    state: &mut ExtState,
    ctx: &mut IndirectWalk<'_>,
    blk: u64,
    depth: u8,
    logical_base: u64,
) -> Result<()> {
    ctx.metas.push(blk);
    let buf = state.read_block(ctx.io, blk)?;
    let span = (ctx.ptrs_per as u64).pow(u32::from(depth - 1));
    for i in 0..ctx.ptrs_per {
        let p = u64::from(le32(&buf, i * 4)?);
        if p == 0 {
            continue;
        }
        let l = logical_base + i as u64 * span;
        if depth == 1 {
            ctx.out.push((l, p, 1));
        } else {
            walk_indirect(state, ctx, p, depth - 1, l)?;
        }
    }
    Ok(())
}

fn expand_runs(runs: &[(u64, u64, u32)], max_blocks: usize) -> Vec<u64> {
    let mut out = Vec::new();
    for &(_logical, phys, len) in runs {
        for i in 0..u64::from(len) {
            if out.len() >= max_blocks {
                return out;
            }
            out.push(phys + i);
        }
    }
    out
}

struct DirEntryRef {
    block_idx: usize,
    phys_block: u64,
    offset: usize,
    prev_offset: Option<usize>,
    ino: u32,
    rec_len: usize,
    name: Vec<u8>,
    file_type: u8,
}

fn has_dir_tail(sb: &ExtSb, block: &[u8]) -> bool {
    if !sb.has_metadata_csum() || block.len() < 12 {
        return false;
    }
    let tail = block.len() - 12;
    block[tail..tail + 4] == [0, 0, 0, 0]
        && block[tail + 4..tail + 6] == 12u16.to_le_bytes()
        && block[tail + 7] == 0xde
}

fn read_dir_entries(
    state: &mut ExtState,
    io: &mut SliceIo,
    dir_ino: u32,
) -> Result<(Vec<u8>, Vec<u64>, Vec<DirEntryRef>)> {
    let inode = state.read_inode(io, dir_ino)?;
    let flags = le32(&inode, I_FLAGS)?;
    if flags & EXT4_INDEX_FL != 0 {
        return Err(refuse(
            "UNSUPPORTED_FEATURE",
            format!(
                "directory inode {dir_ino} uses htree index (EXT4_INDEX_FL); linear directories only"
            ),
        ));
    }
    let mode = le16(&inode, I_MODE)?;
    let size = state.sb.inode_size_of(&inode, mode)? as usize;
    let max_blocks = size.div_ceil(state.sb.block_size as usize);
    let (runs, _) = state.read_mapping(io, &inode)?;
    let phys_blocks = expand_runs(&runs, max_blocks);
    let typed = state.sb.has_filetype();
    let mut entries = Vec::new();
    for (bi, &phys) in phys_blocks.iter().enumerate() {
        let block = state.read_block(io, phys)?;
        let limit = if has_dir_tail(&state.sb, &block) {
            block.len() - 12
        } else {
            block.len()
        };
        let mut off = 0usize;
        let mut prev_off = None;
        while off < limit {
            let ino = le32(&block, off)?;
            let raw_rec = le16(&block, off + 4)?;
            let rec_len = if block.len() == 65536 && raw_rec == u16::MAX {
                65536
            } else {
                usize::from(raw_rec)
            };
            let nlen = if typed {
                usize::from(block[off + 6])
            } else {
                usize::from(le16(&block, off + 6)?)
            };
            if rec_len < 8 + nlen || !rec_len.is_multiple_of(4) || off + rec_len > limit {
                return Err(Error::Invalid(format!(
                    "corrupt directory entry in inode {dir_ino} at offset {off}"
                )));
            }
            let ftype = if typed { block[off + 7] } else { 0 };
            if ino != 0 {
                entries.push(DirEntryRef {
                    block_idx: bi,
                    phys_block: phys,
                    offset: off,
                    prev_offset: prev_off,
                    ino,
                    rec_len,
                    name: block[off + 8..off + 8 + nlen].to_vec(),
                    file_type: ftype,
                });
            }
            prev_off = Some(off);
            off += rec_len;
        }
    }
    Ok((inode, phys_blocks, entries))
}

fn validate_ext_name(name: &str) -> Result<Vec<u8>> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(Error::Usage("Ext filename must be 1..=255 bytes".into()));
    }
    if bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(Error::Usage(
            "Ext filename cannot contain '/' or NUL".into(),
        ));
    }
    Ok(bytes.to_vec())
}

fn init_fresh_inode(sb: &ExtSb, spec: FreshInodeSpec<'_>) -> Result<Vec<u8>> {
    let mut inode = vec![0u8; sb.inode_size as usize];
    let now_u32 = spec.now.max(0) as u32;
    put16(&mut inode, I_MODE, spec.mode);
    put16(&mut inode, I_UID, 0);
    put32(&mut inode, I_SIZE_LO, spec.size as u32);
    if spec.mode & 0xf000 == 0x8000 && (sb.has_large_file() || sb.has_huge_file()) {
        put32(&mut inode, I_SIZE_HI, (spec.size >> 32) as u32);
    }
    put32(&mut inode, I_ATIME, now_u32);
    put32(&mut inode, I_CTIME, now_u32);
    put32(&mut inode, I_MTIME, now_u32);
    put32(&mut inode, I_DTIME, 0);
    put16(&mut inode, I_GID, 0);
    put16(&mut inode, I_LINKS, spec.links);
    sb.set_i_blocks(&mut inode, spec.blocks_512)?;
    let flags = if sb.has_extents() { EXT4_EXTENTS_FL } else { 0 };
    put32(&mut inode, I_FLAGS, flags);
    inode[I_BLOCK..I_BLOCK + 60].copy_from_slice(spec.i_block);
    put32(&mut inode, I_GENERATION, spec.generation.max(1));
    if sb.inode_size > 128 && sb.want_extra_isize > 0 {
        put16(&mut inode, I_EXTRA_SIZE, sb.want_extra_isize);
        if sb.want_extra_isize >= 0x1c && inode.len() >= I_CRTIME + 4 {
            put32(&mut inode, I_CRTIME, now_u32);
        }
    }
    Ok(inode)
}

fn write_dirent_header(
    buf: &mut [u8],
    off: usize,
    ino: u32,
    rec_len: usize,
    name: &[u8],
    ftype: u8,
    typed: bool,
) {
    put32(buf, off, ino);
    let raw_rec = if rec_len == 65536 {
        u16::MAX
    } else {
        rec_len as u16
    };
    put16(buf, off + 4, raw_rec);
    if typed {
        buf[off + 6] = name.len() as u8;
        buf[off + 7] = ftype;
    } else {
        put16(buf, off + 6, name.len() as u16);
    }
    buf[off + 8..off + 8 + name.len()].copy_from_slice(name);
    let pad_start = off + 8 + name.len();
    let pad_end = off + rec_len;
    buf[pad_start..pad_end].fill(0);
}

fn insert_linear_dirent(
    state: &mut ExtState,
    io: &mut SliceIo,
    dir_ino: u32,
    target_ino: u32,
    name: &[u8],
    ftype: u8,
) -> Result<bool> {
    let mut inode = state.read_inode(io, dir_ino)?;
    let dir_gen = le32(&inode, I_GENERATION)?;
    let mode = le16(&inode, I_MODE)?;
    let dir_size = state.sb.inode_size_of(&inode, mode)?;
    let bs = state.sb.block_size as usize;
    let typed = state.sb.has_filetype();
    let needed = (8 + name.len()).next_multiple_of(4);
    let (runs, old_meta) = state.read_mapping(io, &inode)?;
    let mut phys_blocks = expand_runs(&runs, (dir_size as usize).div_ceil(bs));

    for &phys in &phys_blocks {
        let mut block = state.read_block(io, phys)?;
        let tail_present = has_dir_tail(&state.sb, &block);
        let limit = if tail_present { bs - 12 } else { bs };
        let mut off = 0usize;
        while off < limit {
            let cur_ino = le32(&block, off)?;
            let raw_rec = le16(&block, off + 4)?;
            let rec_len = if bs == 65536 && raw_rec == u16::MAX {
                65536
            } else {
                usize::from(raw_rec)
            };
            let nlen = if typed {
                usize::from(block[off + 6])
            } else {
                usize::from(le16(&block, off + 6)?)
            };
            if cur_ino == 0 && rec_len >= needed {
                write_dirent_header(&mut block, off, target_ino, rec_len, name, ftype, typed);
                state.sb.update_dirblock_csum(dir_ino, dir_gen, &mut block);
                state.write_block(phys, block);
                return Ok(false);
            }
            if cur_ino != 0 {
                let actual = (8 + nlen).next_multiple_of(4);
                let slack = rec_len.saturating_sub(actual);
                if slack >= needed {
                    let old_rec = if actual == 65536 {
                        u16::MAX
                    } else {
                        actual as u16
                    };
                    put16(&mut block, off + 4, old_rec);
                    write_dirent_header(
                        &mut block,
                        off + actual,
                        target_ino,
                        slack,
                        name,
                        ftype,
                        typed,
                    );
                    state.sb.update_dirblock_csum(dir_ino, dir_gen, &mut block);
                    state.write_block(phys, block);
                    return Ok(false);
                }
            }
            off += rec_len;
        }
    }

    // No room in existing directory blocks: allocate a new block and rebuild mapping.
    let (prefer_g, _, _) = state.inode_offset(dir_ino)?;
    let new_blk = state.alloc_blocks(1, prefer_g)?[0];
    let mut block = vec![0u8; bs];
    let usable = if state.sb.has_metadata_csum() {
        bs - 12
    } else {
        bs
    };
    write_dirent_header(&mut block, 0, target_ino, usable, name, ftype, typed);
    if state.sb.has_metadata_csum() {
        put32(&mut block, usable, 0);
        put16(&mut block, usable + 4, 12);
        block[usable + 6] = 0;
        block[usable + 7] = 0xde;
        state.sb.update_dirblock_csum(dir_ino, dir_gen, &mut block);
    }
    state.write_block(new_blk, block);
    phys_blocks.push(new_blk);

    let (new_iblock, new_meta) = if le32(&inode, I_FLAGS)? & EXT4_EXTENTS_FL != 0 {
        state.build_extent_tree(dir_ino, dir_gen, &phys_blocks, prefer_g)?
    } else {
        state.build_indirect_blocks(&phys_blocks, prefer_g)?
    };
    for old_m in old_meta {
        state.free_block(old_m)?;
    }
    let new_size = dir_size + u64::from(state.sb.block_size);
    let total_blocks = (phys_blocks.len() + new_meta.len()) as u64;
    let factor = state.sb.i_blocks_unit(le32(&inode, I_FLAGS)?);
    let acl = state.sb.file_acl(&inode)?;
    let extra_acl = u64::from(acl != 0);
    inode[I_BLOCK..I_BLOCK + 60].copy_from_slice(&new_iblock);
    put32(&mut inode, I_SIZE_LO, new_size as u32);
    let now_u32 = Utc::now().timestamp().max(0) as u32;
    put32(&mut inode, I_MTIME, now_u32);
    put32(&mut inode, I_CTIME, now_u32);
    state
        .sb
        .set_i_blocks(&mut inode, (total_blocks + extra_acl) * factor)?;
    state.write_inode(dir_ino, inode)?;
    Ok(true)
}

fn free_inode_blocks_and_xattr(
    state: &mut ExtState,
    io: &mut SliceIo,
    inode: &[u8],
) -> Result<u64> {
    let mode = le16(inode, I_MODE)?;
    let size = state.sb.inode_size_of(inode, mode)? as usize;
    let max_blocks = size.div_ceil(state.sb.block_size as usize);
    let (runs, metas) = state.read_mapping(io, inode)?;
    let data_blocks = expand_runs(&runs, max_blocks);
    let mut freed = 0u64;
    for b in data_blocks {
        state.free_block(b)?;
        freed += 1;
    }
    for m in metas {
        state.free_block(m)?;
        freed += 1;
    }
    let acl = state.sb.file_acl(inode)?;
    if acl != 0 {
        let mut xbuf = state.read_block(io, acl)?;
        if le32(&xbuf, 0)? == EXT4_XATTR_MAGIC {
            let refcnt = le32(&xbuf, 4)?;
            if refcnt <= 1 {
                state.free_block(acl)?;
                freed += 1;
            } else {
                put32(&mut xbuf, 4, refcnt - 1);
                state.sb.update_xattr_block_csum(acl, &mut xbuf);
                state.write_block(acl, xbuf);
            }
        }
    }
    Ok(freed)
}

fn resolve_dir_ino(state: &mut ExtState, io: &mut SliceIo, dir_parts: &[String]) -> Result<u32> {
    let mut cur = 2u32; // Ext root inode
    for part in dir_parts {
        let want = validate_ext_name(part)?;
        let (_, _, entries) = read_dir_entries(state, io, cur)?;
        let found = entries
            .into_iter()
            .find(|e| e.name == want)
            .ok_or_else(|| Error::Invalid(format!("parent directory '{part}' not found")))?;
        let child_inode = state.read_inode(io, found.ino)?;
        let mode = le16(&child_inode, I_MODE)?;
        if mode & 0xf000 != 0x4000 {
            return Err(Error::Invalid(format!("'{part}' is not a directory")));
        }
        cur = found.ino;
    }
    Ok(cur)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute(
    path: &Path,
    offset: u64,
    len: u64,
    op: FsOp,
    parts: &[String],
    data: Option<&[u8]>,
    overwrite: bool,
    apply: bool,
) -> Result<FsWritePlan> {
    let mut io = if apply {
        SliceIo::open_rw(path, offset, len)?
    } else {
        SliceIo::open_ro(path, offset, len)?
    };
    let mut state = ExtState::load(&mut io, len)?;
    let (parent_parts, leaf) = parts.split_at(parts.len() - 1);
    let leaf_bytes = validate_ext_name(&leaf[0])?;
    let parent_ino = resolve_dir_ino(&mut state, &mut io, parent_parts)?;
    let (parent_inode, _, entries) = read_dir_entries(&mut state, &mut io, parent_ino)?;
    let existing = entries.into_iter().find(|e| e.name == leaf_bytes);
    let (parent_group, _, _) = state.inode_offset(parent_ino)?;
    let bs = state.sb.block_size as usize;
    let now = Utc::now().timestamp();

    let mut plan = FsWritePlan::blank(op, state.sb.fs_name(), format_fs_path(parts));
    plan.unit_kind = "block";
    let start_free_blocks = state.sb.free_blocks;

    match op {
        FsOp::Put => {
            let bytes = data.ok_or_else(|| Error::Usage("missing input file data".into()))?;
            plan.size_bytes = bytes.len() as u64;
            let need_data = bytes.len().div_ceil(bs);

            if let Some(ex) = existing {
                if !overwrite {
                    return Err(Error::Invalid(format!(
                        "target '{}' already exists (pass --overwrite to replace)",
                        plan.target_path
                    )));
                }
                let mut target_inode = state.read_inode(&mut io, ex.ino)?;
                let mode = le16(&target_inode, I_MODE)?;
                if mode & 0xf000 != 0x8000 {
                    return Err(Error::Invalid(format!(
                        "target '{}' is not a regular file",
                        plan.target_path
                    )));
                }
                let (old_runs, old_meta) = state.read_mapping(&mut io, &target_inode)?;
                let old_size = state.sb.inode_size_of(&target_inode, mode)? as usize;
                let old_data = expand_runs(&old_runs, old_size.div_ceil(bs));
                let old_count = (old_data.len() + old_meta.len()) as u64;
                plan.overwritten = true;
                plan.freed_units = old_count;
                plan.allocated_inode = Some(ex.ino);

                let (grp, _, _) = state.inode_offset(ex.ino)?;
                let mut freed_early = false;
                if (state.sb.free_blocks as usize) < need_data + 2 {
                    for b in &old_data {
                        state.free_block(*b)?;
                    }
                    for m in &old_meta {
                        state.free_block(*m)?;
                    }
                    freed_early = true;
                }
                let phys_blocks = state.alloc_blocks(need_data, grp)?;
                for (i, &p) in phys_blocks.iter().enumerate() {
                    let s = i * bs;
                    let e = (s + bs).min(bytes.len());
                    let mut buf = vec![0u8; bs];
                    buf[..e - s].copy_from_slice(&bytes[s..e]);
                    state.write_block(p, buf);
                }
                let generation = le32(&target_inode, I_GENERATION)?;
                let (i_block, new_meta) = if state.sb.has_extents() {
                    state.build_extent_tree(ex.ino, generation, &phys_blocks, grp)?
                } else {
                    state.build_indirect_blocks(&phys_blocks, grp)?
                };
                if !freed_early {
                    for b in &old_data {
                        state.free_block(*b)?;
                    }
                    for m in &old_meta {
                        state.free_block(*m)?;
                    }
                }
                let flags = if state.sb.has_extents() {
                    (le32(&target_inode, I_FLAGS)? & !EXT4_HUGE_FILE_FL) | EXT4_EXTENTS_FL
                } else {
                    le32(&target_inode, I_FLAGS)? & !EXT4_HUGE_FILE_FL
                };
                let acl = state.sb.file_acl(&target_inode)?;
                let blocks_512 =
                    (phys_blocks.len() as u64 + new_meta.len() as u64 + u64::from(acl != 0))
                        * u64::from(state.sb.block_size / 512);
                put32(&mut target_inode, I_SIZE_LO, bytes.len() as u32);
                if state.sb.has_large_file() || state.sb.has_huge_file() {
                    put32(
                        &mut target_inode,
                        I_SIZE_HI,
                        (bytes.len() as u64 >> 32) as u32,
                    );
                }
                put32(&mut target_inode, I_FLAGS, flags);
                put32(&mut target_inode, I_MTIME, now.max(0) as u32);
                put32(&mut target_inode, I_CTIME, now.max(0) as u32);
                target_inode[I_BLOCK..I_BLOCK + 60].copy_from_slice(&i_block);
                state.sb.set_i_blocks(&mut target_inode, blocks_512)?;
                state.write_inode(ex.ino, target_inode)?;
                plan.allocated_units = (phys_blocks.len() + new_meta.len()) as u64;
            } else {
                let new_ino = state.alloc_inode(parent_group, false)?;
                let (grp, _, _) = state.inode_offset(new_ino)?;
                let prev_raw = state.read_inode(&mut io, new_ino)?;
                let prev_gen = le32(&prev_raw, I_GENERATION).unwrap_or(0);
                let new_gen = prev_gen.wrapping_add(1).max(1);
                let phys_blocks = state.alloc_blocks(need_data, grp)?;
                for (i, &p) in phys_blocks.iter().enumerate() {
                    let s = i * bs;
                    let e = (s + bs).min(bytes.len());
                    let mut buf = vec![0u8; bs];
                    buf[..e - s].copy_from_slice(&bytes[s..e]);
                    state.write_block(p, buf);
                }
                let (i_block, meta_blocks) = if state.sb.has_extents() {
                    state.build_extent_tree(new_ino, new_gen, &phys_blocks, grp)?
                } else {
                    state.build_indirect_blocks(&phys_blocks, grp)?
                };
                let blocks_512 = (phys_blocks.len() as u64 + meta_blocks.len() as u64)
                    * u64::from(state.sb.block_size / 512);
                let new_inode = init_fresh_inode(
                    &state.sb,
                    FreshInodeSpec {
                        generation: new_gen,
                        mode: MODE_REG,
                        links: 1,
                        size: bytes.len() as u64,
                        blocks_512,
                        i_block: &i_block,
                        now,
                    },
                )?;
                state.write_inode(new_ino, new_inode)?;
                let ftype = if state.sb.has_filetype() {
                    FT_REG_FILE
                } else {
                    0
                };
                let expanded = insert_linear_dirent(
                    &mut state,
                    &mut io,
                    parent_ino,
                    new_ino,
                    &leaf_bytes,
                    ftype,
                )?;
                plan.dir_expanded = expanded;
                plan.allocated_inode = Some(new_ino);
                plan.allocated_units = start_free_blocks.saturating_sub(state.sb.free_blocks);
            }
        }
        FsOp::Mkdir => {
            if existing.is_some() {
                return Err(Error::Invalid(format!(
                    "target '{}' already exists",
                    plan.target_path
                )));
            }
            let new_ino = state.alloc_inode(parent_group, true)?;
            let (grp, _, _) = state.inode_offset(new_ino)?;
            let prev_raw = state.read_inode(&mut io, new_ino)?;
            let prev_gen = le32(&prev_raw, I_GENERATION).unwrap_or(0);
            let new_gen = prev_gen.wrapping_add(1).max(1);
            let dir_blk = state.alloc_blocks(1, grp)?[0];

            let typed = state.sb.has_filetype();
            let ftype_dir = if typed { FT_DIR } else { 0 };
            let usable = if state.sb.has_metadata_csum() {
                bs - 12
            } else {
                bs
            };
            let mut dbuf = vec![0u8; bs];
            write_dirent_header(&mut dbuf, 0, new_ino, 12, b".", ftype_dir, typed);
            write_dirent_header(
                &mut dbuf,
                12,
                parent_ino,
                usable - 12,
                b"..",
                ftype_dir,
                typed,
            );
            if state.sb.has_metadata_csum() {
                put32(&mut dbuf, usable, 0);
                put16(&mut dbuf, usable + 4, 12);
                dbuf[usable + 6] = 0;
                dbuf[usable + 7] = 0xde;
                state.sb.update_dirblock_csum(new_ino, new_gen, &mut dbuf);
            }
            state.write_block(dir_blk, dbuf);

            let (i_block, meta_blocks) = if state.sb.has_extents() {
                state.build_extent_tree(new_ino, new_gen, &[dir_blk], grp)?
            } else {
                state.build_indirect_blocks(&[dir_blk], grp)?
            };
            let blocks_512 = (1 + meta_blocks.len() as u64) * u64::from(state.sb.block_size / 512);
            let new_inode = init_fresh_inode(
                &state.sb,
                FreshInodeSpec {
                    generation: new_gen,
                    mode: MODE_DIR,
                    links: 2,
                    size: state.sb.block_size as u64,
                    blocks_512,
                    i_block: &i_block,
                    now,
                },
            )?;
            state.write_inode(new_ino, new_inode)?;

            let expanded = insert_linear_dirent(
                &mut state,
                &mut io,
                parent_ino,
                new_ino,
                &leaf_bytes,
                ftype_dir,
            )?;
            // Re-read parent inode in case insert_linear_dirent expanded it.
            let mut p_inode = state.read_inode(&mut io, parent_ino)?;
            let p_links = le16(&p_inode, I_LINKS)?;
            put16(&mut p_inode, I_LINKS, p_links.saturating_add(1));
            put32(&mut p_inode, I_MTIME, now.max(0) as u32);
            put32(&mut p_inode, I_CTIME, now.max(0) as u32);
            state.write_inode(parent_ino, p_inode)?;

            plan.dir_expanded = expanded;
            plan.allocated_inode = Some(new_ino);
            plan.allocated_units = start_free_blocks.saturating_sub(state.sb.free_blocks);
        }
        FsOp::Rm => {
            let ex = existing.ok_or_else(|| {
                Error::Invalid(format!("target '{}' not found", plan.target_path))
            })?;
            let mut target_inode = state.read_inode(&mut io, ex.ino)?;
            let mode = le16(&target_inode, I_MODE)?;
            let is_dir = mode & 0xf000 == 0x4000;
            if is_dir {
                let (_, _, children) = read_dir_entries(&mut state, &mut io, ex.ino)?;
                if children.iter().any(|c| c.name != b"." && c.name != b"..") {
                    return Err(Error::Invalid(format!(
                        "directory '{}' is not empty",
                        plan.target_path
                    )));
                }
            }
            plan.size_bytes = state.sb.inode_size_of(&target_inode, mode)?;

            // Unlink directory entry (merge rec_len into previous entry or zero inode).
            let mut dblock = state.read_block(&mut io, ex.phys_block)?;
            let _ = ex.block_idx;
            let _ = ex.file_type;
            if let Some(prev_off) = ex.prev_offset {
                let prev_rec = usize::from(le16(&dblock, prev_off + 4)?);
                let merged = prev_rec + ex.rec_len;
                let raw_merged = if merged == 65536 {
                    u16::MAX
                } else {
                    merged as u16
                };
                put16(&mut dblock, prev_off + 4, raw_merged);
                dblock[ex.offset..ex.offset + ex.rec_len].fill(0);
            } else {
                put32(&mut dblock, ex.offset, 0);
            }
            let p_gen = le32(&parent_inode, I_GENERATION)?;
            state
                .sb
                .update_dirblock_csum(parent_ino, p_gen, &mut dblock);
            state.write_block(ex.phys_block, dblock);

            // Update parent mtime/ctime (and decrement i_links_count when removing a directory).
            let mut p_inode = state.read_inode(&mut io, parent_ino)?;
            if is_dir {
                let p_links = le16(&p_inode, I_LINKS)?;
                put16(&mut p_inode, I_LINKS, p_links.saturating_sub(1));
            }
            put32(&mut p_inode, I_MTIME, now.max(0) as u32);
            put32(&mut p_inode, I_CTIME, now.max(0) as u32);
            state.write_inode(parent_ino, p_inode)?;

            // Decrement target inode link count; free inode and blocks when links reach 0.
            let links = le16(&target_inode, I_LINKS)?;
            let new_links = if is_dir && links <= 2 {
                0
            } else {
                links.saturating_sub(1)
            };
            put16(&mut target_inode, I_LINKS, new_links);
            put32(&mut target_inode, I_CTIME, now.max(0) as u32);
            if new_links == 0 {
                let freed = free_inode_blocks_and_xattr(&mut state, &mut io, &target_inode)?;
                plan.freed_units = freed;
                plan.freed_inode = Some(ex.ino);
                put32(&mut target_inode, I_DTIME, now.max(0) as u32);
                put32(&mut target_inode, I_SIZE_LO, 0);
                if state.sb.has_large_file() || state.sb.has_huge_file() {
                    put32(&mut target_inode, I_SIZE_HI, 0);
                }
                state.sb.set_i_blocks(&mut target_inode, 0)?;
                target_inode[I_BLOCK..I_BLOCK + 60].fill(0);
                put32(&mut target_inode, I_FILE_ACL_LO, 0);
                if state.sb.rev_level >= 1 && (state.sb.wide() || state.sb.creator_os == 0) {
                    put16(&mut target_inode, I_FILE_ACL_HI, 0);
                }
                state.free_inode(ex.ino, is_dir)?;
            }
            state.write_inode(ex.ino, target_inode)?;
        }
    }

    if apply {
        state.flush(&mut io)?;
    }
    Ok(plan)
}
