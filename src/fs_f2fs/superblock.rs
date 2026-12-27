//! F2FS dual superblock parsing (`+1024 B` and `+5120 B`) and lightweight region probing.

use super::layout::*;
use crate::error::Result;
use serde::Serialize;

/// Parsed F2FS superblock metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Superblock {
    pub major_ver: u16,
    pub minor_ver: u16,
    pub log_sectorsize: u32,
    pub log_sectors_per_block: u32,
    pub log_blocksize: u32,
    pub block_size: u32,
    pub log_blocks_per_seg: u32,
    pub blocks_per_seg: u32,
    pub segs_per_sec: u32,
    pub secs_per_zone: u32,
    pub checksum_offset: u32,
    pub block_count: u64,
    pub section_count: u32,
    pub segment_count: u32,
    pub segment_count_ckpt: u32,
    pub segment_count_sit: u32,
    pub segment_count_nat: u32,
    pub segment_count_ssa: u32,
    pub segment_count_main: u32,
    pub segment0_blkaddr: u32,
    pub cp_blkaddr: u32,
    pub sit_blkaddr: u32,
    pub nat_blkaddr: u32,
    pub ssa_blkaddr: u32,
    pub main_blkaddr: u32,
    pub root_ino: u32,
    pub node_ino: u32,
    pub meta_ino: u32,
    pub uuid: [u8; 16],
    pub uuid_string: String,
    pub label: Option<String>,
    pub cp_payload: u32,
    pub feature: u32,
    pub sb_checksum_ok: Option<bool>,
    /// `"primary"` when SB0 was used, `"backup"` when SB1 was used.
    pub superblock_source: &'static str,
    /// Status of SB0 for diagnostics (`"ok"`, `"bad_magic"`, `"bad_geometry"`, `"bad_checksum"`, `"unreadable"`).
    pub sb0_status: &'static str,
    /// Status of SB1 for diagnostics.
    pub sb1_status: &'static str,
    /// True when both SB0 and SB1 parsed cleanly but disagree on key geometry/identity fields.
    pub copies_differ: bool,
}

impl Superblock {
    /// True when `F2FS_FEATURE_ENCRYPT` is enabled on this volume.
    pub(crate) fn encrypt_enabled(&self) -> bool {
        (self.feature & F2FS_FEATURE_ENCRYPT) != 0
    }

    /// Human-readable feature flag names.
    pub(crate) fn feature_names(&self) -> Vec<&'static str> {
        const BITS: &[(u32, &str)] = &[
            (F2FS_FEATURE_ENCRYPT, "encrypt"),
            (F2FS_FEATURE_BLKZONED, "blkzoned"),
            (F2FS_FEATURE_ATOMIC_WRITE, "atomic_write"),
            (F2FS_FEATURE_EXTRA_ATTR, "extra_attr"),
            (F2FS_FEATURE_PRJQUOTA, "project_quota"),
            (F2FS_FEATURE_INODE_CHKSUM, "inode_checksum"),
            (F2FS_FEATURE_FLEXIBLE_INLINE_XATTR, "flexible_inline_xattr"),
            (F2FS_FEATURE_QUOTA_INO, "quota"),
            (F2FS_FEATURE_INODE_CRTIME, "inode_crtime"),
            (F2FS_FEATURE_LOST_FOUND, "lost_found"),
            (F2FS_FEATURE_VERITY, "verity"),
            (F2FS_FEATURE_SB_CHKSUM, "sb_checksum"),
            (F2FS_FEATURE_CASEFOLD, "casefold"),
            (F2FS_FEATURE_COMPRESSION, "compression"),
            (F2FS_FEATURE_RO, "ro"),
        ];
        BITS.iter()
            .filter_map(|&(bit, name)| ((self.feature & bit) != 0).then_some(name))
            .collect()
    }

    /// Convert a Main-area block address into `(segno, blkoff_in_segment)`.
    pub(crate) fn main_seg_offset(&self, blkaddr: u32) -> Option<(u32, usize)> {
        if blkaddr < self.main_blkaddr || self.blocks_per_seg == 0 {
            return None;
        }
        let rel = blkaddr - self.main_blkaddr;
        let segno = rel / self.blocks_per_seg;
        if segno >= self.segment_count_main {
            return None;
        }
        let blkoff = usize::try_from(rel % self.blocks_per_seg).ok()?;
        Some((segno, blkoff))
    }

    /// Total number of Main-area blocks covered by `segment_count_main`.
    pub(crate) fn main_block_end(&self) -> u64 {
        u64::from(self.main_blkaddr).saturating_add(
            u64::from(self.segment_count_main).saturating_mul(u64::from(self.blocks_per_seg)),
        )
    }

    /// Parse one raw 3072-byte `f2fs_super_block` slice.
    ///
    /// Returns `Ok(sb)` on structural validity, or `Err(status_tag)` identifying the defect.
    pub(crate) fn parse_raw(
        buf: &[u8],
        source: &'static str,
    ) -> std::result::Result<Self, &'static str> {
        if buf.len() < SB_SIZE {
            return Err("unreadable");
        }
        if le32(buf, SB_MAGIC) != Some(F2FS_SUPER_MAGIC) {
            return Err("bad_magic");
        }
        let major_ver = le16(buf, SB_MAJOR_VER).ok_or("bad_geometry")?;
        let minor_ver = le16(buf, SB_MINOR_VER).ok_or("bad_geometry")?;
        let log_sectorsize = le32(buf, SB_LOG_SECTORSIZE).ok_or("bad_geometry")?;
        let log_sectors_per_block = le32(buf, SB_LOG_SECTORS_PER_BLOCK).ok_or("bad_geometry")?;
        let log_blocksize = le32(buf, SB_LOG_BLOCKSIZE).ok_or("bad_geometry")?;
        let log_blocks_per_seg = le32(buf, SB_LOG_BLOCKS_PER_SEG).ok_or("bad_geometry")?;
        if log_blocksize != F2FS_LOG_BLKSIZE
            || !(9..=12).contains(&log_sectorsize)
            || log_sectorsize.saturating_add(log_sectors_per_block) != log_blocksize
            || log_blocks_per_seg > 16
        {
            return Err("bad_geometry");
        }
        let block_size = 1u32 << log_blocksize;
        let blocks_per_seg = 1u32 << log_blocks_per_seg;
        let segs_per_sec = le32(buf, SB_SEGS_PER_SEC).ok_or("bad_geometry")?;
        let secs_per_zone = le32(buf, SB_SECS_PER_ZONE).ok_or("bad_geometry")?;
        let checksum_offset = le32(buf, SB_CHECKSUM_OFFSET).ok_or("bad_geometry")?;
        let block_count = le64(buf, SB_BLOCK_COUNT).ok_or("bad_geometry")?;
        let section_count = le32(buf, SB_SECTION_COUNT).ok_or("bad_geometry")?;
        let segment_count = le32(buf, SB_SEGMENT_COUNT).ok_or("bad_geometry")?;
        let segment_count_ckpt = le32(buf, SB_SEGMENT_COUNT_CKPT).ok_or("bad_geometry")?;
        let segment_count_sit = le32(buf, SB_SEGMENT_COUNT_SIT).ok_or("bad_geometry")?;
        let segment_count_nat = le32(buf, SB_SEGMENT_COUNT_NAT).ok_or("bad_geometry")?;
        let segment_count_ssa = le32(buf, SB_SEGMENT_COUNT_SSA).ok_or("bad_geometry")?;
        let segment_count_main = le32(buf, SB_SEGMENT_COUNT_MAIN).ok_or("bad_geometry")?;
        let segment0_blkaddr = le32(buf, SB_SEGMENT0_BLKADDR).ok_or("bad_geometry")?;
        let cp_blkaddr = le32(buf, SB_CP_BLKADDR).ok_or("bad_geometry")?;
        let sit_blkaddr = le32(buf, SB_SIT_BLKADDR).ok_or("bad_geometry")?;
        let nat_blkaddr = le32(buf, SB_NAT_BLKADDR).ok_or("bad_geometry")?;
        let ssa_blkaddr = le32(buf, SB_SSA_BLKADDR).ok_or("bad_geometry")?;
        let main_blkaddr = le32(buf, SB_MAIN_BLKADDR).ok_or("bad_geometry")?;
        let root_ino = le32(buf, SB_ROOT_INO).ok_or("bad_geometry")?;
        let node_ino = le32(buf, SB_NODE_INO).ok_or("bad_geometry")?;
        let meta_ino = le32(buf, SB_META_INO).ok_or("bad_geometry")?;
        let cp_payload = le32(buf, SB_CP_PAYLOAD).ok_or("bad_geometry")?;
        let feature = le32(buf, SB_FEATURE).ok_or("bad_geometry")?;

        if block_count == 0
            || segment_count == 0
            || segment_count_ckpt < 2
            || segment_count_sit == 0
            || segment_count_nat == 0
            || segment_count_ssa == 0
            || segment_count_main == 0
            || segs_per_sec == 0
            || secs_per_zone == 0
            || root_ino == 0
            || node_ino == 0
            || meta_ino == 0
        {
            return Err("bad_geometry");
        }
        // Segment regions must be ordered and stay within `block_count`.
        let sum_segs = u64::from(segment_count_ckpt)
            .checked_add(u64::from(segment_count_sit))
            .and_then(|v| v.checked_add(u64::from(segment_count_nat)))
            .and_then(|v| v.checked_add(u64::from(segment_count_ssa)))
            .and_then(|v| v.checked_add(u64::from(segment_count_main)))
            .ok_or("bad_geometry")?;
        if sum_segs > u64::from(segment_count) {
            return Err("bad_geometry");
        }
        if !(segment0_blkaddr <= cp_blkaddr
            && cp_blkaddr < sit_blkaddr
            && sit_blkaddr < nat_blkaddr
            && nat_blkaddr < ssa_blkaddr
            && ssa_blkaddr < main_blkaddr
            && u64::from(main_blkaddr) < block_count)
        {
            return Err("bad_geometry");
        }
        if u64::from(cp_payload) >= u64::from(blocks_per_seg) {
            return Err("bad_geometry");
        }

        let sb_checksum_ok = if (feature & F2FS_FEATURE_SB_CHKSUM) != 0 {
            let off = checksum_offset as usize;
            if off != SB_CRC || off + 4 > buf.len() {
                return Err("bad_checksum");
            }
            let stored = le32(buf, off).ok_or("bad_checksum")?;
            let calc = f2fs_crc32(&buf[..off]);
            if stored != calc {
                return Err("bad_checksum");
            }
            Some(true)
        } else {
            None
        };

        let uuid: [u8; 16] = buf
            .get(SB_UUID..SB_UUID + 16)
            .and_then(|s| s.try_into().ok())
            .ok_or("bad_geometry")?;
        let label = buf
            .get(SB_VOLUME_NAME..SB_VOLUME_NAME + SB_VOLUME_NAME_BYTES)
            .and_then(decode_utf16le_label);

        Ok(Self {
            major_ver,
            minor_ver,
            log_sectorsize,
            log_sectors_per_block,
            log_blocksize,
            block_size,
            log_blocks_per_seg,
            blocks_per_seg,
            segs_per_sec,
            secs_per_zone,
            checksum_offset,
            block_count,
            section_count,
            segment_count,
            segment_count_ckpt,
            segment_count_sit,
            segment_count_nat,
            segment_count_ssa,
            segment_count_main,
            segment0_blkaddr,
            cp_blkaddr,
            sit_blkaddr,
            nat_blkaddr,
            ssa_blkaddr,
            main_blkaddr,
            root_ino,
            node_ino,
            meta_ino,
            uuid,
            uuid_string: format_uuid(&uuid),
            label,
            cp_payload,
            feature,
            sb_checksum_ok,
            superblock_source: source,
            sb0_status: if source == "primary" {
                "ok"
            } else {
                "unreadable"
            },
            sb1_status: if source == "backup" {
                "ok"
            } else {
                "unreadable"
            },
            copies_differ: false,
        })
    }

    /// Compare core layout and identity fields between SB0 and SB1.
    fn same_core(&self, other: &Self) -> bool {
        self.block_count == other.block_count
            && self.log_blocksize == other.log_blocksize
            && self.log_blocks_per_seg == other.log_blocks_per_seg
            && self.segment_count == other.segment_count
            && self.segment_count_ckpt == other.segment_count_ckpt
            && self.segment_count_sit == other.segment_count_sit
            && self.segment_count_nat == other.segment_count_nat
            && self.segment_count_ssa == other.segment_count_ssa
            && self.segment_count_main == other.segment_count_main
            && self.cp_blkaddr == other.cp_blkaddr
            && self.sit_blkaddr == other.sit_blkaddr
            && self.nat_blkaddr == other.nat_blkaddr
            && self.ssa_blkaddr == other.ssa_blkaddr
            && self.main_blkaddr == other.main_blkaddr
            && self.root_ino == other.root_ino
            && self.uuid == other.uuid
            && self.feature == other.feature
    }

    /// Read both SB0 (+1024 B) and SB1 (+5120 B) from `media`, falling back to SB1 if SB0 is
    /// missing, corrupted, or fails CRC32.
    ///
    /// Fails if neither superblock is usable.
    pub(crate) fn read(media: &mut impl Media) -> Result<Self> {
        let len = media.len();
        let sb0 = if SB0_OFFSET
            .checked_add(SB_SIZE as u64)
            .is_some_and(|e| e <= len)
        {
            let mut buf = vec![0u8; SB_SIZE];
            if media.read(SB0_OFFSET, &mut buf).is_ok() {
                Self::parse_raw(&buf, "primary")
            } else {
                Err("unreadable")
            }
        } else {
            Err("unreadable")
        };

        let sb1 = if SB1_OFFSET
            .checked_add(SB_SIZE as u64)
            .is_some_and(|e| e <= len)
        {
            let mut buf = vec![0u8; SB_SIZE];
            if media.read(SB1_OFFSET, &mut buf).is_ok() {
                Self::parse_raw(&buf, "backup")
            } else {
                Err("unreadable")
            }
        } else {
            Err("unreadable")
        };

        let sb0_status = match &sb0 {
            Ok(_) => "ok",
            Err(tag) => tag,
        };
        let sb1_status = match &sb1 {
            Ok(_) => "ok",
            Err(tag) => tag,
        };
        match (sb0, sb1) {
            (Ok(mut primary), Ok(backup)) => {
                primary.sb0_status = sb0_status;
                primary.sb1_status = sb1_status;
                primary.copies_differ = !primary.same_core(&backup);
                Ok(primary)
            }
            (Ok(mut primary), Err(_)) => {
                primary.sb0_status = sb0_status;
                primary.sb1_status = sb1_status;
                Ok(primary)
            }
            (Err(_), Ok(mut backup)) => {
                backup.sb0_status = sb0_status;
                backup.sb1_status = sb1_status;
                Ok(backup)
            }
            (Err(e0), Err(e1)) => Err(invalid(format!(
                "missing or invalid F2FS superblock (SB0: {e0}, SB1: {e1})"
            ))),
        }
    }
}

/// Lightweight probe over the first 8 KiB of a region.
///
/// Checks SB0 at +1024 B and SB1 at +5120 B for magic `0xF2F52010`, valid block/segment geometry,
/// and optional CRC32. Returns `Some(label)` if an F2FS superblock is found.
pub(crate) fn probe_head(head: &[u8]) -> Option<Option<String>> {
    for (off, name) in [
        (SB0_OFFSET as usize, "primary"),
        (SB1_OFFSET as usize, "backup"),
    ] {
        let Some(end) = off.checked_add(SB_SIZE) else {
            continue;
        };
        let Some(slice) = head.get(off..end) else {
            continue;
        };
        if let Ok(sb) = Superblock::parse_raw(slice, name) {
            return Some(sb.label);
        }
    }
    None
}
