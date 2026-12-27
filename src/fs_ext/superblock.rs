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
    #[serde(skip)]
    pub reserved_gdt: u16,
    #[serde(skip)]
    pub backup_groups: [u32; 2],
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
    /// "primary", or the backup copy that replaced a damaged primary superblock.
    pub superblock_source: String,
    #[serde(skip)]
    pub raw: Vec<u8>,
    #[serde(skip)]
    pub uuid: [u8; 16],
    /// Seed of metadata checksums when it is stored instead of derived from the UUID.
    #[serde(skip)]
    pub checksum_seed: Option<u32>,
}

/// Groups whose first block can hold a backup superblock, in the order they are tried.
pub(crate) const BACKUP_PROBE_GROUPS: [u64; 8] = [1, 3, 5, 7, 9, 25, 27, 49];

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
    /// Read the primary superblock. When it is damaged, continue from the first valid backup
    /// copy and say so in `superblock_source`. Fails when no copy describes a valid geometry.
    pub(crate) fn read(reader: &mut BlockReader) -> Result<Self> {
        let mut b = [0; SUPER_SIZE];
        reader.read(SUPER_OFFSET, &mut b)?;
        let primary = match Self::parse(&b, reader.length) {
            Ok(fs) => return Ok(fs),
            Err(e) => e,
        };
        // A backup sits in the first block of group 1, 3, 5, ... The group size is unknown
        // without a superblock, so try the default of eight blocks per bitmap byte for each
        // block size. A copy must name its own group and repeat that geometry.
        for log in 0..=6u32 {
            let size = 1024u64 << log;
            let first = u64::from(log == 0);
            for group in BACKUP_PROBE_GROUPS {
                let Some(at) = (group * 8 * size + first).checked_mul(size) else {
                    continue;
                };
                if at
                    .checked_add(SUPER_SIZE as u64)
                    .is_none_or(|end| end > reader.length)
                {
                    continue;
                }
                reader.read(at, &mut b)?;
                if let Ok(mut fs) = Self::parse(&b, reader.length)
                    && u64::from(le16(&b, BLOCK_GROUP_NR)?) == group
                    && u64::from(fs.block_size) == size
                    && u64::from(fs.blocks_per_group) == 8 * size
                {
                    fs.superblock_source = format!("backup in group {group}");
                    // A backup is not updated when the filesystem is mounted, so it cannot
                    // say whether the journal is dirty. Let the journal itself decide.
                    fs.needs_recovery = true;
                    return Ok(fs);
                }
            }
        }
        Err(primary)
    }

    /// Report whether a block group starts with backup copies of the superblock and descriptors.
    pub(crate) fn has_backup(&self, group: u64) -> bool {
        if self.compat & 512 != 0 {
            return self.backup_groups.iter().any(|g| u64::from(*g) == group);
        }
        self.ro_compat & 1 == 0
            || group == 1
            || [3, 5, 7].iter().any(|&base| {
                let mut n = group;
                while n > 1 && n.is_multiple_of(base) {
                    n /= base
                }
                n == 1
            })
    }

    pub(crate) fn parse(b: &[u8], length: u64) -> Result<Self> {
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
        let bigalloc = ro_compat & 0x200 != 0;
        let expected_first =
            u32::from(block_size == 1024 && (!bigalloc || le32(b, LOG_CLUSTER_SIZE)? == 0));
        if first_data_block != expected_first {
            return Err(Error::Invalid("invalid first data block".into()));
        }
        if blocks_per_group == 0
            || block_count <= first_data_block.into()
            || block_count > length / u64::from(block_size)
        {
            return Err(Error::Invalid(
                "invalid block count, group size or truncated filesystem".into(),
            ));
        }
        let groups = (block_count - u64::from(first_data_block)).div_ceil(blocks_per_group.into());
        let descriptor_size = if wide { le16(b, DESC_SIZE)? } else { 32 };
        let revision = le32(b, REVISION)?;
        if revision > 1 {
            return Err(Error::Invalid("unsupported Ext revision".into()));
        }
        let inode_size = if revision == 0 {
            128
        } else {
            le16(b, INODE_SIZE)?
        };
        if !(descriptor_size.is_power_of_two()
            && descriptor_size <= 1024
            && (!wide || descriptor_size >= 64)
            && inode_size.is_power_of_two()
            && inode_size >= 128
            && u32::from(inode_size) <= block_size)
        {
            return Err(Error::Invalid("invalid descriptor or inode size".into()));
        }
        // Every group needs two allocation bitmaps plus space for its inode table.
        // flex_bg may move those blocks between groups, but cannot remove them.
        let inodes_per_group = le32(b, INODES_PER_GROUP)?;
        let table_blocks =
            (u64::from(inodes_per_group) * u64::from(inode_size)).div_ceil(block_size.into());
        if u64::from(blocks_per_group) < 2 + table_blocks || groups > u64::from(u32::MAX) {
            return Err(Error::Invalid("invalid group metadata geometry".into()));
        }
        if incompat & 16 == 0 {
            let descriptors = groups
                .checked_mul(descriptor_size.into())
                .ok_or_else(|| Error::Invalid("group descriptor table overflow".into()))?;
            let available = block_count - u64::from(first_data_block) - 1;
            if descriptors.div_ceil(block_size.into()) > available {
                return Err(Error::Invalid(
                    "group descriptor table exceeds filesystem".into(),
                ));
            }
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
            reserved_gdt: le16(b, RESERVED_GDT)?,
            backup_groups: [le32(b, BACKUP_GROUPS)?, le32(b, BACKUP_GROUPS + 4)?],
            inode_size,
            inodes: le32(b, INODES)?,
            inodes_per_group,
            compat,
            incompat,
            ro_compat,
            features,
            needs_recovery: incompat & 4 != 0,
            fast_commit: compat & 0x400 != 0,
            inline_data: incompat & 0x8000 != 0,
            bigalloc,
            meta_bg: incompat & 16 != 0,
            external_journal: incompat & 8 != 0
                || le32(b, JOURNAL_DEV)? != 0
                || field::<16>(b, JOURNAL_UUID)? != [0; 16],
            encrypt: incompat & 0x10000 != 0,
            superblock_source: "primary".into(),
            raw: b.to_vec(),
            uuid: field::<16>(b, UUID)?,
            checksum_seed: (incompat & 0x2000 != 0)
                .then(|| le32(b, CHECKSUM_SEED))
                .transpose()?,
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
            (self.superblock_source != "primary", "BACKUP_SUPERBLOCK"),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> [u8; SUPER_SIZE] {
        let mut b = [0; SUPER_SIZE];
        for (at, value) in [
            (LOG_BLOCK_SIZE, 2u32),
            (BLOCKS_LO, 64),
            (BLOCKS_PER_GROUP, 32),
            (REVISION, 1),
            (INCOMPAT, 128),
        ] {
            b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [(MAGIC, 0xef53u16), (INODE_SIZE, 256), (DESC_SIZE, 64)] {
            b[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        b
    }

    #[test]
    fn rejects_inconsistent_geometry() {
        for (at, value, reason) in [
            (FIRST_DATA, 1, "first data block"),
            (REVISION, 2, "revision"),
            (DESC_SIZE, 2048, "descriptor or inode size"),
            (LOG_BLOCK_SIZE, 7, "Ext block size"),
            (BLOCKS_PER_GROUP, 0, "block count"),
            (BLOCKS_HI, u32::MAX, "block count"),
            (DESC_SIZE, 48, "descriptor or inode size"),
            (INODE_SIZE, 96, "descriptor or inode size"),
            (BLOCKS_LO, 0, "block count"),
            (LOG_BLOCK_SIZE, 0, "first data block"),
        ] {
            let mut b = header();
            if at == DESC_SIZE || at == INODE_SIZE {
                b[at..at + 2].copy_from_slice(&u16::try_from(value).unwrap().to_le_bytes());
            } else {
                b[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
            let err = Superblock::parse(&b, 64 * 4096)
                .err()
                .expect("invalid geometry was accepted");
            assert!(
                err.to_string().contains(reason),
                "field {at:#x} = {value}: {err}"
            );
        }
    }

    #[test]
    fn rejects_groups_too_small_for_their_metadata() {
        let mut b = header();
        b[BLOCKS_PER_GROUP..BLOCKS_PER_GROUP + 4].copy_from_slice(&1u32.to_le_bytes());
        assert!(Superblock::parse(&b, 64 * 4096).is_err());
    }

    #[test]
    fn accepts_small_blocks_with_bigalloc_clusters() {
        let mut b = header();
        b[LOG_BLOCK_SIZE..LOG_BLOCK_SIZE + 4].copy_from_slice(&0u32.to_le_bytes());
        b[LOG_CLUSTER_SIZE..LOG_CLUSTER_SIZE + 4].copy_from_slice(&4u32.to_le_bytes());
        b[RO_COMPAT..RO_COMPAT + 4].copy_from_slice(&0x200u32.to_le_bytes());
        let fs = Superblock::parse(&b, 64 * 1024).unwrap();
        assert_eq!(fs.first_data_block, 0);
        assert_eq!(fs.warnings(), ["BIGALLOC"]);
    }

    #[test]
    fn reports_each_feature_warning() {
        let mut b = header();
        for (at, value) in [
            (INCOMPAT, 0x8001_801cu32),
            (COMPAT, 0x8000_0400),
            (RO_COMPAT, 0x8000_0200),
        ] {
            b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let fs = Superblock::parse(&b, 64 * 4096).unwrap();
        assert_eq!(
            fs.warnings(),
            [
                "NEEDS_RECOVERY",
                "FAST_COMMIT",
                "INLINE_DATA",
                "BIGALLOC",
                "META_BG",
                "EXTERNAL_JOURNAL",
                "ENCRYPT",
                "unknown_compat_0x80000000",
                "unknown_incompat_0x80000000",
                "unknown_ro_compat_0x80000000"
            ]
        );
    }
}
