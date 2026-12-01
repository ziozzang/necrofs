use super::layout::*;
use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct Superblock {
    pub block_size: u32,
    pub block_count: u64,
    pub first_data_block: u32,
    pub blocks_per_group: u32,
    pub groups: u64,
    pub descriptor_size: u16,
    pub inode_size: u16,
    pub inodes: u32,
    pub inodes_per_group: u32,
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
    pub features: Vec<String>,
    pub needs_recovery: bool,
    pub fast_commit: bool,
    pub inline_data: bool,
    pub bigalloc: bool,
    pub meta_bg: bool,
    pub external_journal: bool,
    pub encrypt: bool,
}

const COMPAT_NAMES: &[(u32, &str)] = &[
    (1, "dir_prealloc"),
    (2, "imagic_inodes"),
    (4, "has_journal"),
    (8, "ext_attr"),
    (16, "resize_inode"),
    (32, "dir_index"),
    (64, "lazy_bg"),
    (128, "exclude_inode"),
    (256, "exclude_bitmap"),
    (512, "sparse_super2"),
    (1024, "fast_commit"),
    (2048, "stable_inodes"),
    (4096, "orphan_file"),
];
const INCOMPAT_NAMES: &[(u32, &str)] = &[
    (1, "compression"),
    (2, "filetype"),
    (4, "needs_recovery"),
    (8, "journal_dev"),
    (16, "meta_bg"),
    (64, "extent"),
    (128, "64bit"),
    (256, "mmp"),
    (512, "flex_bg"),
    (1024, "ea_inode"),
    (4096, "dirdata"),
    (8192, "metadata_csum_seed"),
    (16384, "large_dir"),
    (32768, "inline_data"),
    (65536, "encrypt"),
    (131072, "casefold"),
];
const RO_NAMES: &[(u32, &str)] = &[
    (1, "sparse_super"),
    (2, "large_file"),
    (4, "btree_dir"),
    (8, "huge_file"),
    (16, "uninit_bg"),
    (32, "dir_nlink"),
    (64, "extra_isize"),
    (128, "has_snapshot"),
    (256, "quota"),
    (512, "bigalloc"),
    (1024, "metadata_csum"),
    (2048, "replica"),
    (4096, "read-only"),
    (8192, "project"),
    (32768, "verity"),
    (65536, "orphan_present"),
];

impl Superblock {
    /// Read the primary superblock and reject invalid geometry or truncated media.
    pub(crate) fn read(reader: &mut BlockReader) -> Result<Self> {
        let mut b = [0; SUPER_SIZE];
        reader.read(SUPER_OFFSET, &mut b)?;
        Self::parse(&b, reader.length)
    }

    fn parse(b: &[u8], length: u64) -> Result<Self> {
        if le16(b, MAGIC)? != 0xef53 {
            return Err(Error::Invalid("missing Ext signature at 0x438".into()));
        }
        let log = le32(b, LOG_BLOCK_SIZE)?;
        if log > 6 {
            return Err(Error::Invalid("invalid Ext block size".into()));
        }
        let block_size = 1024u32 << log;
        let compat = le32(b, COMPAT)?;
        let incompat = le32(b, INCOMPAT)?;
        let ro_compat = le32(b, RO_COMPAT)?;
        let wide = incompat & 0x80 != 0;
        let high = if wide { le32(b, BLOCKS_HI)? } else { 0 };
        let block_count = (u64::from(high) << 32) | u64::from(le32(b, BLOCKS_LO)?);
        let first_data_block = le32(b, FIRST_DATA)?;
        let blocks_per_group = le32(b, BLOCKS_PER_GROUP)?;
        if blocks_per_group == 0
            || block_count <= first_data_block.into()
            || first_data_block > 1
            || block_count > length / u64::from(block_size)
        {
            return Err(Error::Invalid(
                "invalid block count, group size or truncated filesystem".into(),
            ));
        }
        let groups = (block_count - u64::from(first_data_block)).div_ceil(blocks_per_group.into());
        let descriptor_size = if wide { le16(b, DESC_SIZE)? } else { 32 };
        let inode_size = if le32(b, REVISION)? == 0 {
            128
        } else {
            le16(b, INODE_SIZE)?
        };
        if !(descriptor_size.is_power_of_two()
            && u32::from(descriptor_size) <= block_size
            && (!wide || descriptor_size >= 64)
            && inode_size.is_power_of_two()
            && inode_size >= 128
            && u32::from(inode_size) <= block_size)
        {
            return Err(Error::Invalid("invalid descriptor or inode size".into()));
        }
        let mut features = Vec::new();
        for (class, word, table) in [
            ("compat", compat, COMPAT_NAMES),
            ("incompat", incompat, INCOMPAT_NAMES),
            ("ro_compat", ro_compat, RO_NAMES),
        ] {
            let mut unknown = word;
            for &(bit, name) in table {
                if word & bit != 0 {
                    features.push(name.to_owned());
                }
                unknown &= !bit;
            }
            if unknown != 0 {
                features.push(format!("unknown_{class}_{unknown:#x}"));
            }
        }
        Ok(Self {
            block_size,
            block_count,
            first_data_block,
            blocks_per_group,
            groups,
            descriptor_size,
            inode_size,
            inodes: le32(b, INODES)?,
            inodes_per_group: le32(b, INODES_PER_GROUP)?,
            compat,
            incompat,
            ro_compat,
            features,
            needs_recovery: incompat & 4 != 0,
            fast_commit: compat & 0x400 != 0,
            inline_data: incompat & 0x8000 != 0,
            bigalloc: ro_compat & 0x200 != 0,
            meta_bg: incompat & 16 != 0,
            external_journal: incompat & 8 != 0
                || le32(b, JOURNAL_DEV)? != 0
                || field::<16>(b, JOURNAL_UUID)? != [0; 16],
            encrypt: incompat & 0x10000 != 0,
        })
    }

    /// Return signals that affect safe interpretation of this filesystem.
    pub(crate) fn warnings(&self) -> Vec<&str> {
        let mut flags: Vec<_> = [
            (self.needs_recovery, "NEEDS_RECOVERY"),
            (self.fast_commit, "FAST_COMMIT"),
            (self.inline_data, "INLINE_DATA"),
            (self.bigalloc, "BIGALLOC"),
            (self.meta_bg, "META_BG"),
            (self.external_journal, "EXTERNAL_JOURNAL"),
            (self.encrypt, "ENCRYPT"),
        ]
        .into_iter()
        .filter_map(|(active, code)| active.then_some(code))
        .collect();
        flags.extend(
            self.features
                .iter()
                .filter(|f| f.starts_with("unknown_"))
                .map(String::as_str),
        );
        flags
    }
}
