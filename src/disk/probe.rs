//! Tell what a region contains from its own first and last bytes.
//!
//! Layout sources: Ext superblock fields from the kernel's Ext4 "Super Block" table
//! (offsets live in `fs_ext/layout.rs`). LVM2 label, LUKS header magic and the Linux
//! md superblock positions from their on-disk format documents: the LVM label sits in
//! one of the first four 512-byte sectors, LUKS starts with "LUKS" 0xBA 0xBE, and md
//! metadata is at the start (1.1), 4 KiB in (1.2), 8 to 12 KiB before the end (1.0)
//! or in the last 64 KiB-aligned block (0.90).
use super::{Ctx, FsKind, ReadAt};
use crate::fs_ext::layout as ext;

const HEAD: usize = 8192;
const MD_MAGIC: u32 = 0xa92b_4efc;

/// Feature bits that Ext2 and Ext3 also understand. Any other bit means Ext4.
const OLD_INCOMPAT: u32 = 0x1f;
const OLD_RO_COMPAT: u32 = 0x7;
const HAS_JOURNAL: u32 = 0x4;
const JOURNAL_DEVICE: u32 = 0x8;
const WIDE_BLOCK_COUNT: u32 = 0x80;
const BIGALLOC: u32 = 0x200;

/// (offset, signature, name) of contents that are recognized but not Ext.
const OTHERS: &[(usize, &[u8], &str)] = &[
    (3, b"NTFS    ", "ntfs"),
    (3, b"EXFAT   ", "exfat"),
    (82, b"FAT32   ", "fat"),
    (54, b"FAT16   ", "fat"),
    (54, b"FAT12   ", "fat"),
    (32, b"NXSB", "apfs"),
    (1024, b"H+\x00\x04", "hfs+"),
    (1024, b"HX\x00\x05", "hfs+"),
    (4086, b"SWAPSPACE2", "swap"),
    (4086, b"SWAP-SPACE", "swap"),
];

fn has(b: &[u8], at: usize, signature: &[u8]) -> bool {
    at.checked_add(signature.len())
        .and_then(|end| b.get(at..end))
        == Some(signature)
}

/// Geometry and identity read from one superblock copy.
pub(crate) struct ExtSuper {
    pub kind: FsKind,
    pub block_size: u64,
    pub blocks: u64,
    pub first_data_block: u64,
    pub blocks_per_group: u64,
    pub groups: u64,
    /// Group this copy belongs to: 0 for the primary, above 0 for a backup.
    pub group: u64,
    pub uuid: [u8; 16],
    pub label: Option<String>,
}

impl ExtSuper {
    /// Bytes the filesystem covers, or `None` when the product overflows.
    pub(crate) fn bytes(&self) -> Option<u64> {
        self.blocks.checked_mul(self.block_size)
    }

    /// Byte distance from the start of the filesystem to the superblock copy of `group`.
    pub(crate) fn copy_offset(&self, group: u64) -> Option<u64> {
        if group == 0 {
            return Some(ext::SUPER_OFFSET);
        }
        group
            .checked_mul(self.blocks_per_group)?
            .checked_add(self.first_data_block)?
            .checked_mul(self.block_size)
    }
}

/// Parse 1024 bytes as an Ext superblock. Strict enough that a stray 0xEF53 does not pass.
pub(crate) fn ext_super(b: &[u8]) -> Option<ExtSuper> {
    if ext::le16(b, ext::MAGIC).ok()? != 0xef53 {
        return None;
    }
    let word = |at| ext::le32(b, at).ok();
    let half = |at| ext::le16(b, at).ok();
    let log = word(ext::LOG_BLOCK_SIZE)?;
    if log > 6 {
        return None;
    }
    let block_size = 1024u64 << log;
    let compat = word(ext::COMPAT)?;
    let incompat = word(ext::INCOMPAT)?;
    let ro_compat = word(ext::RO_COMPAT)?;
    let high = if incompat & WIDE_BLOCK_COUNT != 0 {
        word(ext::BLOCKS_HI)?
    } else {
        0
    };
    let blocks = (u64::from(high) << 32) | u64::from(word(ext::BLOCKS_LO)?);
    let first_data_block = u64::from(word(ext::FIRST_DATA)?);
    let blocks_per_group = u64::from(word(ext::BLOCKS_PER_GROUP)?);
    let inodes_per_group = u64::from(word(ext::INODES_PER_GROUP)?);
    let inodes = u64::from(word(ext::INODES)?);
    let bigalloc = ro_compat & BIGALLOC != 0;
    let first_ok = match (block_size, first_data_block) {
        (1024, 1) => true,
        (1024, 0) => bigalloc,
        (_, first) => first == 0,
    };
    if !first_ok
        || blocks_per_group == 0
        || inodes_per_group == 0
        || blocks <= first_data_block
        || (!bigalloc && blocks_per_group > 8 * block_size)
        || inodes_per_group > 8 * block_size
        || word(ext::REVISION)? > 1
        || half(ext::STATE)? > 7
        || half(ext::ERRORS)? > 3
        || word(ext::CREATOR_OS)? > 4
    {
        return None;
    }
    let groups = (blocks - first_data_block).div_ceil(blocks_per_group);
    if groups > u64::from(u32::MAX) || groups.checked_mul(inodes_per_group) != Some(inodes) {
        return None;
    }
    let kind = if incompat & JOURNAL_DEVICE != 0 {
        FsKind::Other("ext-journal")
    } else if incompat & !OLD_INCOMPAT != 0 || ro_compat & !OLD_RO_COMPAT != 0 {
        FsKind::Ext4
    } else if compat & HAS_JOURNAL != 0 {
        FsKind::Ext3
    } else {
        FsKind::Ext2
    };
    let label = b
        .get(ext::VOLUME_NAME..ext::VOLUME_NAME + 16)
        .and_then(|raw| {
            let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
            let text: String = String::from_utf8_lossy(raw.get(..end)?)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            (!text.is_empty()).then_some(text)
        });
    Some(ExtSuper {
        kind,
        block_size,
        blocks,
        first_data_block,
        blocks_per_group,
        groups,
        group: u64::from(half(ext::BLOCK_GROUP_NR)?),
        uuid: ext::field(b, ext::UUID).ok()?,
        label,
    })
}

/// Fast check for a valid Ext2/3/4 primary superblock at byte 1024.
pub(crate) fn is_ext_primary(reader: &crate::safety::reader::BlockReader) -> bool {
    if reader.length < 2048 {
        return false;
    }
    let mut sb = [0u8; 1024];
    reader.read_shared(1024, &mut sb).is_ok() && ext_super(&sb).is_some()
}

/// Name the filesystem whose boot sector this is, when sector 0 is not a partition table.
pub(crate) fn boot_sector(first: &[u8]) -> Option<&'static str> {
    if let Some((fat, _)) = crate::fs_fat::probe(first) {
        return Some(fat.name());
    }
    if let Some((mac, _)) = crate::fs_mac::probe_head(first) {
        return Some(mac.name());
    }
    if crate::fs_ntfs::probe(first).is_some() {
        return Some("ntfs");
    }
    if crate::fs_xfs::probe(first).is_some() {
        return Some("xfs");
    }
    if crate::fs_squashfs::probe_head(first).is_some() {
        return Some("squashfs");
    }
    OTHERS
        .iter()
        .filter(|(at, _, _)| *at < 512)
        .find(|(at, signature, _)| has(first, *at, signature))
        .map(|(_, _, name)| *name)
}

fn md_at<R: ReadAt + ?Sized>(ctx: &Ctx<'_, R>, at: u64, major: u32) -> bool {
    ctx.read(at, 8).is_some_and(|b| {
        b.first_chunk().map(|m| u32::from_le_bytes(*m)) == Some(MD_MAGIC)
            && b.get(4..)
                .and_then(|v| v.first_chunk())
                .map(|v| u32::from_le_bytes(*v))
                == Some(major)
    })
}

/// Classify a region. Returns the kind, the Ext volume label if any, and a remark for
/// contents that are recognized but cannot be read yet.
pub(super) fn kind<R: ReadAt + ?Sized>(
    ctx: &Ctx<'_, R>,
    start: u64,
    len: u64,
    check_zfs: bool,
) -> (FsKind, Option<String>, Option<&'static str>) {
    let wanted = len.min(HEAD as u64) as usize;
    let Some(head) = ctx.read(start, wanted) else {
        return (FsKind::Unknown, None, None);
    };
    if has(&head, 0, b"LUKS\xba\xbe") {
        return (FsKind::Encrypted, None, Some("a LUKS encrypted volume"));
    }
    if has(&head, 3, b"-FVE-FS-") {
        return (
            FsKind::Encrypted,
            None,
            Some("a BitLocker encrypted volume"),
        );
    }
    if (0..4).any(|s| has(&head, s * 512, b"LABELONE") && has(&head, s * 512 + 24, b"LVM2 001")) {
        return (FsKind::Lvm, None, Some("an LVM physical volume"));
    }
    // Linux software RAID keeps its metadata at the start (1.1, 1.2) or the end (1.0, 0.90).
    let sectors = len / 512;
    let tail_v1 = sectors
        .checked_sub(16)
        .map(|s| (s & !7) * 512)
        .is_some_and(|at| md_at(ctx, start.saturating_add(at), 1));
    let tail_v0 = (len & !0xffff)
        .checked_sub(0x1_0000)
        .is_some_and(|at| md_at(ctx, start.saturating_add(at), 0));
    let front = md_at(ctx, start, 1) || md_at(ctx, start.saturating_add(4096), 1);
    let inner = head.get(1024..2048).and_then(ext_super);
    if front || tail_v1 || tail_v0 {
        let remark = if inner.is_some() && !front {
            "a Linux software RAID member with its metadata at the end. If it is one half of a mirror, the Ext filesystem inside starts at the same byte and can be tried as it is"
        } else {
            "a Linux software RAID member"
        };
        return (FsKind::Raid, inner.and_then(|s| s.label), Some(remark));
    }
    if let Some(found) = inner {
        return (found.kind, found.label, None);
    }
    if let Some((fat, label)) = crate::fs_fat::probe(&head) {
        return (FsKind::Fat(fat), label, None);
    }
    if let Some((fat, label)) = crate::fs_fat::probe_backup_at(len, |at, buf| {
        ctx.read(start.saturating_add(at), buf.len())
            .map(|bytes| buf.copy_from_slice(&bytes))
    }) {
        return (FsKind::Fat(fat), label, None);
    }
    if let Some(label) = crate::fs_f2fs::probe_head(&head) {
        return (FsKind::F2fs, label, None);
    }
    if let Some((mac, label)) = crate::fs_mac::probe_head(&head) {
        return (FsKind::Mac(mac), label, None);
    }
    if let Some(mac) = crate::fs_mac::hfs::probe_alternate_at(len, |at, buf| {
        ctx.read(start.saturating_add(at), buf.len())
            .map(|bytes| buf.copy_from_slice(&bytes))
    }) {
        return (FsKind::Mac(mac), None, None);
    }
    if crate::fs_ntfs::probe(&head).is_some()
        || crate::fs_ntfs::probe_backup_at(len, |at, buf| {
            ctx.read(start.saturating_add(at), buf.len()).map(|bytes| {
                buf.copy_from_slice(&bytes);
            })
        })
        .is_some()
    {
        return (FsKind::Ntfs, None, None);
    }
    if let Some(info) = crate::fs_xfs::probe(&head) {
        return (FsKind::Xfs, info.label, None);
    }
    if !ctx.is_remote()
        && let Some(sb) = crate::fs_xfs::Superblock::find_backup_at(len, |at, buf| {
            ctx.read(start.saturating_add(at), buf.len())
                .map(|bytes| buf.copy_from_slice(&bytes))
        })
    {
        return (FsKind::Xfs, sb.label, None);
    }
    if crate::fs_squashfs::probe_head(&head).is_some() {
        return (FsKind::Squashfs, None, None);
    }
    if let Some(label) = crate::fs_iso::probe_udf_at(len, |at, buf| {
        ctx.read(start.saturating_add(at), buf.len())
            .map(|b| buf.copy_from_slice(&b))
    }) {
        return (FsKind::Udf, label, None);
    }
    if let Some(label) = crate::fs_iso::probe_iso_at(len, |at, buf| {
        ctx.read(start.saturating_add(at), buf.len())
            .map(|b| buf.copy_from_slice(&b))
    }) {
        return (FsKind::Iso9660, label, None);
    }
    if check_zfs
        && let Some(label) = crate::fs_zfs::probe_at(len, |at, buf| {
            ctx.read(start.saturating_add(at), buf.len())
                .map(|b| buf.copy_from_slice(&b))
        })
    {
        return (FsKind::Zfs, label, None);
    }
    if let Some((_, _, name)) = OTHERS
        .iter()
        .find(|(at, signature, _)| has(&head, *at, signature))
    {
        return (FsKind::Other(name), None, None);
    }
    let mut btrfs_magic = false;
    for &(sb_name, sb_off) in &crate::fs_btrfs::layout::SB_MIRRORS {
        if len >= sb_off.saturating_add(crate::fs_btrfs::layout::SB_SIZE as u64)
            && let Some(sb) = ctx.read(
                start.saturating_add(sb_off),
                crate::fs_btrfs::layout::SB_SIZE,
            )
        {
            if let Some(label) = crate::fs_btrfs::superblock::probe_copy(&sb, sb_name, sb_off) {
                return (FsKind::Btrfs, label, None);
            }
            if has(&sb, crate::fs_btrfs::layout::SB_MAGIC_OFF, b"_BHRfS_M") {
                btrfs_magic = true;
            }
        }
    }
    if btrfs_magic {
        return (FsKind::Other("btrfs"), None, None);
    }
    (FsKind::Unknown, None, None)
}

pub(super) struct Seen {
    pub fs: FsKind,
    pub label: Option<String>,
}

/// Classify a region and note contents that are recognized but not readable yet.
pub(super) fn region<R: ReadAt + ?Sized>(
    ctx: &mut Ctx<'_, R>,
    start: u64,
    len: u64,
    what: &str,
) -> Seen {
    region_opts(ctx, start, len, what, true)
}

/// Classify a region, optionally skipping deep ZFS vdev-label probes (e.g. when a live GPT/MBR
/// table occupies offset 0..0x4400 and collides with ZFS L0 nvlist).
pub(super) fn region_opts<R: ReadAt + ?Sized>(
    ctx: &mut Ctx<'_, R>,
    start: u64,
    len: u64,
    what: &str,
    check_zfs: bool,
) -> Seen {
    let (fs, label, remark) = kind(ctx, start, len, check_zfs);
    if let Some(remark) = remark {
        ctx.note(format!(
            "CONTAINER_NOT_READABLE {what} is {remark}. necrofs cannot look inside it yet."
        ));
    }
    Seen { fs, label }
}
