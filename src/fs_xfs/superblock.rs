//! XFS v4 and v5 superblock (`XFSB`) parsing, CRC32C checks, backups, and addressing math.

use super::{Media, be16, be32, be64, format_uuid, invalid, layout as L, u8_at, verify_crc32c};
use crate::error::Result;
use serde::Serialize;

/// Parsed XFS superblock geometry and identity.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Superblock {
    /// On-disk format version (`4` or `5`).
    pub version: u8,
    /// Raw `sb_versionnum` bitfield.
    pub versionnum: u16,
    /// Filesystem block size in bytes.
    pub blocksize: u32,
    /// Disk sector size in bytes.
    pub sectsize: u16,
    /// Inode size in bytes.
    pub inodesize: u16,
    /// Inodes per filesystem block (`blocksize / inodesize`).
    pub inopblock: u16,
    /// Total data blocks (`sb_dblocks`).
    pub dblocks: u64,
    /// Allocation group size in blocks (`sb_agblocks`).
    pub agblocks: u32,
    /// Number of allocation groups (`sb_agcount`).
    pub agcount: u32,
    /// Root directory inode number (`sb_rootino`).
    pub rootino: u64,
    /// First fsblock of internal journal log (`0` if external).
    pub logstart: u64,
    /// Journal log length in filesystem blocks.
    pub logblocks: u32,
    /// Log sector size in bytes.
    pub logsectsize: u16,
    pub blocklog: u8,
    pub sectlog: u8,
    pub inodelog: u8,
    pub inopblog: u8,
    pub agblklog: u8,
    pub dirblklog: u8,
    pub inprogress: u8,
    pub icount: u64,
    pub ifree: u64,
    pub fdblocks: u64,
    pub features2: u32,
    pub features_compat: u32,
    pub features_ro_compat: u32,
    pub features_incompat: u32,
    pub features_log_incompat: u32,
    pub lsn: u64,
    #[serde(skip)]
    pub uuid: [u8; 16],
    pub uuid_text: String,
    #[serde(skip)]
    pub meta_uuid: [u8; 16],
    pub label: Option<String>,
    /// Where this superblock came from (`"primary"` or `"backup_ag_<n>"`).
    pub superblock_source: &'static str,
    /// True when this copy is v5 and passed CRC32C; `None` for v4.
    pub crc_ok: Option<bool>,
}

impl Superblock {
    /// True for XFS v5 (CRC-protected metadata).
    pub(crate) fn is_v5(&self) -> bool {
        self.version == 5
    }

    /// True when directory entries store the 1-byte `ftype` field after the name.
    pub(crate) fn has_ftype(&self) -> bool {
        if self.is_v5() {
            self.features_incompat & L::SB_FEAT_INCOMPAT_FTYPE != 0
        } else {
            self.features2 & L::SB_VERSION2_FTYPE != 0
        }
    }

    /// True when sparse inode chunks (`SPINODES`) are enabled.
    pub(crate) fn has_spinodes(&self) -> bool {
        self.is_v5() && self.features_incompat & L::SB_FEAT_INCOMPAT_SPINODES != 0
    }

    /// True when `BIGTIME` timestamps are enabled.
    pub(crate) fn has_bigtime(&self) -> bool {
        self.is_v5() && self.features_incompat & L::SB_FEAT_INCOMPAT_BIGTIME != 0
    }

    /// True when `NEEDSREPAIR` flag is set on v5.
    pub(crate) fn needs_repair(&self) -> bool {
        self.is_v5() && self.features_incompat & L::SB_FEAT_INCOMPAT_NEEDSREPAIR != 0
    }

    /// UUID stamped into v5 metadata headers (`sb_meta_uuid` when `META_UUID` is set, else `sb_uuid`).
    pub(crate) fn metadata_uuid(&self) -> &[u8; 16] {
        if self.is_v5() && self.features_incompat & L::SB_FEAT_INCOMPAT_META_UUID != 0 {
            &self.meta_uuid
        } else {
            &self.uuid
        }
    }

    /// Total filesystem length in bytes (`sb_dblocks * sb_blocksize`).
    pub(crate) fn total_bytes(&self) -> Option<u64> {
        self.dblocks.checked_mul(u64::from(self.blocksize))
    }

    /// Directory block size in bytes (`sb_blocksize << sb_dirblklog`).
    pub(crate) fn dir_block_size(&self) -> Option<u32> {
        self.blocksize.checked_shl(u32::from(self.dirblklog))
    }

    /// Byte offset of the start of Allocation Group `agno`.
    pub(crate) fn ag_offset(&self, agno: u32) -> Option<u64> {
        if agno >= self.agcount {
            return None;
        }
        u64::from(agno)
            .checked_mul(u64::from(self.agblocks))?
            .checked_mul(u64::from(self.blocksize))
    }

    /// Length in blocks of Allocation Group `agno` (the final AG may be shorter).
    pub(crate) fn ag_len_blocks(&self, agno: u32) -> Option<u32> {
        if agno >= self.agcount {
            return None;
        }
        let start = u64::from(agno).checked_mul(u64::from(self.agblocks))?;
        if start >= self.dblocks {
            return None;
        }
        let rem = self.dblocks - start;
        let len = rem.min(u64::from(self.agblocks));
        u32::try_from(len).ok()
    }

    /// Convert an AG-relative block `(agno, agbno)` to a linear filesystem block number.
    pub(crate) fn agbno_to_daddr_block(&self, agno: u32, agbno: u32) -> Option<u64> {
        let ag_len = self.ag_len_blocks(agno)?;
        if agbno >= ag_len {
            return None;
        }
        u64::from(agno)
            .checked_mul(u64::from(self.agblocks))?
            .checked_add(u64::from(agbno))
    }

    /// Convert an encoded XFS `fsblock` (`(agno << agblklog) | agbno`) to `(agno, agbno)`.
    pub(crate) fn split_fsblock(&self, fsbno: u64) -> Option<(u32, u32)> {
        if fsbno == L::NULL_FSBLOCK {
            return None;
        }
        let shift = u32::from(self.agblklog);
        if shift >= 64 {
            return None;
        }
        let mask = (1u64 << shift) - 1;
        let agbno = u32::try_from(fsbno & mask).ok()?;
        let agno = u32::try_from(fsbno >> shift).ok()?;
        let ag_len = self.ag_len_blocks(agno)?;
        if agbno >= ag_len {
            return None;
        }
        Some((agno, agbno))
    }

    /// Convert an encoded XFS `fsblock` to a byte offset from the start of the volume.
    pub(crate) fn fsblock_to_byte(&self, fsbno: u64) -> Option<u64> {
        let (agno, agbno) = self.split_fsblock(fsbno)?;
        let lin = self.agbno_to_daddr_block(agno, agbno)?;
        lin.checked_mul(u64::from(self.blocksize))
    }

    /// Convert a linear filesystem block number (`agno * agblocks + agbno`) to a byte offset.
    pub(crate) fn lin_block_to_byte(&self, lin_block: u64) -> Option<u64> {
        if lin_block >= self.dblocks {
            return None;
        }
        lin_block.checked_mul(u64::from(self.blocksize))
    }

    /// Combine `(agno, agino)` into a full XFS inode number.
    pub(crate) fn make_ino(&self, agno: u32, agino: u32) -> Option<u64> {
        if agno >= self.agcount {
            return None;
        }
        let shift = u32::from(self.inopblog).checked_add(u32::from(self.agblklog))?;
        if shift >= 63 {
            return None;
        }
        let agbno = agino >> u32::from(self.inopblog);
        if agbno >= self.ag_len_blocks(agno)? {
            return None;
        }
        Some((u64::from(agno) << shift) | u64::from(agino))
    }

    /// Split an XFS inode number into `(agno, agbno, slot_in_block)`.
    pub(crate) fn split_ino(&self, ino: u64) -> Option<(u32, u32, u16)> {
        if ino == 0 {
            return None;
        }
        let inopblog = u32::from(self.inopblog);
        let agblklog = u32::from(self.agblklog);
        let total_shift = inopblog.checked_add(agblklog)?;
        if total_shift >= 63 {
            return None;
        }
        let off_mask = (1u64 << inopblog) - 1;
        let blk_mask = (1u64 << agblklog) - 1;
        let offset = u16::try_from(ino & off_mask).ok()?;
        let agbno = u32::try_from((ino >> inopblog) & blk_mask).ok()?;
        let agno = u32::try_from(ino >> total_shift).ok()?;
        if offset >= self.inopblock || agbno >= self.ag_len_blocks(agno)? {
            return None;
        }
        Some((agno, agbno, offset))
    }

    /// Byte offset of inode `ino` within the volume.
    pub(crate) fn inode_to_byte(&self, ino: u64) -> Option<u64> {
        let (agno, agbno, offset) = self.split_ino(ino)?;
        let lin = self.agbno_to_daddr_block(agno, agbno)?;
        lin.checked_mul(u64::from(self.blocksize))?
            .checked_add(u64::from(offset).checked_mul(u64::from(self.inodesize))?)
    }

    /// Parse an XFS v4 or v5 superblock from `buf`.
    ///
    /// Does not reject a v5 superblock on CRC32C mismatch; instead `crc_ok` is set to
    /// `Some(false)` so callers such as `check` can report `XFS_SB_CHECKSUM_BAD` honestly.
    pub(crate) fn parse(buf: &[u8], volume_len: u64) -> Result<Self> {
        if buf.len() < L::SB_MIN_SIZE_V4 {
            return Err(invalid("buffer too short for XFS superblock"));
        }
        if be32(buf, L::SB_MAGICNUM) != Some(L::SB_MAGIC) {
            return Err(invalid("missing XFS superblock magic 'XFSB'"));
        }
        let versionnum = be16(buf, L::SB_VERSIONNUM).ok_or_else(|| invalid("bad sb_versionnum"))?;
        let version = (versionnum & L::SB_VERSION_NUMBITS) as u8;
        if version != 4 && version != 5 {
            return Err(invalid(format!(
                "unsupported XFS superblock version {version}"
            )));
        }
        if version == 5 && buf.len() < L::SB_MIN_SIZE_V5 {
            return Err(invalid("buffer too short for XFS v5 superblock"));
        }
        let blocksize = be32(buf, L::SB_BLOCKSIZE).ok_or_else(|| invalid("bad sb_blocksize"))?;
        if !(L::MIN_BLOCK_SIZE..=L::MAX_BLOCK_SIZE).contains(&blocksize)
            || !blocksize.is_power_of_two()
        {
            return Err(invalid(format!("invalid XFS block size {blocksize}")));
        }
        let sectsize = be16(buf, L::SB_SECTSIZE).ok_or_else(|| invalid("bad sb_sectsize"))?;
        if !(L::MIN_SECTOR_SIZE..=L::MAX_SECTOR_SIZE).contains(&sectsize)
            || !sectsize.is_power_of_two()
        {
            return Err(invalid(format!("invalid XFS sector size {sectsize}")));
        }
        let inodesize = be16(buf, L::SB_INODESIZE).ok_or_else(|| invalid("bad sb_inodesize"))?;
        if !(L::MIN_INODE_SIZE..=L::MAX_INODE_SIZE).contains(&inodesize)
            || !inodesize.is_power_of_two()
            || u32::from(inodesize) > blocksize
        {
            return Err(invalid(format!("invalid XFS inode size {inodesize}")));
        }
        let inopblock = be16(buf, L::SB_INOPBLOCK).ok_or_else(|| invalid("bad sb_inopblock"))?;
        if u32::from(inopblock) != blocksize / u32::from(inodesize) {
            return Err(invalid(
                "XFS sb_inopblock disagrees with blocksize/inodesize",
            ));
        }
        let blocklog = u8_at(buf, L::SB_BLOCKLOG).ok_or_else(|| invalid("bad sb_blocklog"))?;
        let sectlog = u8_at(buf, L::SB_SECTLOG).ok_or_else(|| invalid("bad sb_sectlog"))?;
        let inodelog = u8_at(buf, L::SB_INODELOG).ok_or_else(|| invalid("bad sb_inodelog"))?;
        let inopblog = u8_at(buf, L::SB_INOPBLOG).ok_or_else(|| invalid("bad sb_inopblog"))?;
        let agblklog = u8_at(buf, L::SB_AGBLKLOG).ok_or_else(|| invalid("bad sb_agblklog"))?;
        let dirblklog = u8_at(buf, L::SB_DIRBLKLOG).ok_or_else(|| invalid("bad sb_dirblklog"))?;
        if u32::from(blocklog) != blocksize.trailing_zeros()
            || u32::from(sectlog) != sectsize.trailing_zeros()
            || u32::from(inodelog) != inodesize.trailing_zeros()
            || u32::from(inopblog) != inopblock.trailing_zeros()
            || dirblklog > L::MAX_DIRBLKLOG
        {
            return Err(invalid("XFS superblock log2 fields do not match sizes"));
        }
        let dblocks = be64(buf, L::SB_DBLOCKS).ok_or_else(|| invalid("bad sb_dblocks"))?;
        let agblocks = be32(buf, L::SB_AGBLOCKS).ok_or_else(|| invalid("bad sb_agblocks"))?;
        let agcount = be32(buf, L::SB_AGCOUNT).ok_or_else(|| invalid("bad sb_agcount"))?;
        if dblocks == 0 || agblocks == 0 || agcount == 0 || agcount > L::MAX_AGS {
            return Err(invalid("invalid XFS AG or block geometry"));
        }
        let expected_ags = dblocks.div_ceil(u64::from(agblocks));
        if expected_ags != u64::from(agcount) {
            return Err(invalid(format!(
                "XFS sb_agcount ({agcount}) disagrees with dblocks/agblocks ({expected_ags})"
            )));
        }
        let expected_agblklog = 32u32.saturating_sub(agblocks.saturating_sub(1).leading_zeros());
        // XFS uses ceil(log2(agblocks)), with a minimum of 1 when agblocks == 1.
        let expected_agblklog = expected_agblklog.max(1);
        if u32::from(agblklog) != expected_agblklog && agblklog != 0 {
            return Err(invalid(format!(
                "XFS sb_agblklog ({agblklog}) disagrees with agblocks ({agblocks})"
            )));
        }
        let total_bytes = dblocks
            .checked_mul(u64::from(blocksize))
            .ok_or_else(|| invalid("XFS total size overflow"))?;
        if volume_len != u64::MAX && total_bytes > volume_len {
            return Err(invalid(format!(
                "XFS superblock claims {total_bytes} bytes but source is only {volume_len} bytes"
            )));
        }

        let logstart = be64(buf, L::SB_LOGSTART).ok_or_else(|| invalid("bad sb_logstart"))?;
        let logblocks = be32(buf, L::SB_LOGBLOCKS).ok_or_else(|| invalid("bad sb_logblocks"))?;
        let rootino = be64(buf, L::SB_ROOTINO).ok_or_else(|| invalid("bad sb_rootino"))?;
        let logsectlog = u8_at(buf, L::SB_LOGSECTLOG).unwrap_or(sectlog);
        let raw_logsect = be16(buf, L::SB_LOGSECTSIZE).unwrap_or(0);
        let logsectsize = if raw_logsect == 0 {
            sectsize
        } else if raw_logsect.is_power_of_two()
            && (L::MIN_SECTOR_SIZE..=L::MAX_SECTOR_SIZE).contains(&raw_logsect)
            && u32::from(logsectlog) == raw_logsect.trailing_zeros()
        {
            raw_logsect
        } else {
            sectsize
        };

        let mut uuid = [0u8; 16];
        if let Some(raw) = buf.get(L::SB_UUID..L::SB_UUID + 16) {
            uuid.copy_from_slice(raw);
        }
        let label = buf
            .get(L::SB_FNAME..L::SB_FNAME + L::SB_FNAME_LEN)
            .and_then(|raw| {
                let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                let text: String = String::from_utf8_lossy(&raw[..end])
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect();
                (!text.is_empty()).then_some(text)
            });

        let features2 = if versionnum & L::SB_VERSION_MOREBITSBIT != 0 {
            be32(buf, L::SB_FEATURES2).unwrap_or(0)
        } else {
            0
        };
        let (
            features_compat,
            features_ro_compat,
            features_incompat,
            features_log_incompat,
            lsn,
            meta_uuid,
            crc_ok,
        ) = if version == 5 {
            let compat = be32(buf, L::SB_FEATURES_COMPAT).unwrap_or(0);
            let ro = be32(buf, L::SB_FEATURES_RO_COMPAT).unwrap_or(0);
            let incompat = be32(buf, L::SB_FEATURES_INCOMPAT).unwrap_or(0);
            let log_incompat = be32(buf, L::SB_FEATURES_LOG_INCOMPAT).unwrap_or(0);
            let lsn = be64(buf, L::SB_LSN).unwrap_or(0);
            let mut muuid = uuid;
            if incompat & L::SB_FEAT_INCOMPAT_META_UUID != 0
                && let Some(raw) = buf.get(L::SB_META_UUID..L::SB_META_UUID + 16)
            {
                muuid.copy_from_slice(raw);
            }
            let ok = if buf.len() >= usize::from(sectsize) {
                Some(verify_crc32c(&buf[..usize::from(sectsize)], L::SB_CRC))
            } else {
                None
            };
            (compat, ro, incompat, log_incompat, lsn, muuid, ok)
        } else {
            (0, 0, 0, 0, 0, uuid, None)
        };

        let uuid_text = format_uuid(&uuid);
        Ok(Self {
            version,
            versionnum,
            blocksize,
            sectsize,
            inodesize,
            inopblock,
            dblocks,
            agblocks,
            agcount,
            rootino,
            logstart,
            logblocks,
            logsectsize,
            blocklog,
            sectlog,
            inodelog,
            inopblog,
            agblklog,
            dirblklog,
            inprogress: u8_at(buf, L::SB_INPROGRESS).unwrap_or(0),
            icount: be64(buf, L::SB_ICOUNT).unwrap_or(0),
            ifree: be64(buf, L::SB_IFREE).unwrap_or(0),
            fdblocks: be64(buf, L::SB_FDBLOCKS).unwrap_or(0),
            features2,
            features_compat,
            features_ro_compat,
            features_incompat,
            features_log_incompat,
            lsn,
            uuid,
            uuid_text,
            meta_uuid,
            label,
            superblock_source: "primary",
            crc_ok,
        })
    }

    /// Read the primary superblock at byte 0 (reading the full sector for v5 CRC32C checks).
    /// Records warnings for bad CRC32C or unsupported features.
    pub(crate) fn read_primary(media: &mut impl Media, warnings: &mut Vec<String>) -> Result<Self> {
        let head_len = media.len().min(L::MAX_SECTOR_SIZE as u64);
        if head_len < L::SB_MIN_SIZE_V4 as u64 {
            return Err(invalid("source is too small to contain an XFS superblock"));
        }
        let peek_len = usize::try_from(head_len.min(512)).unwrap_or(512);
        let mut peek = vec![0u8; peek_len];
        media.read(0, &mut peek)?;
        let sectsize = be16(&peek, L::SB_SECTSIZE)
            .filter(|&s| {
                (L::MIN_SECTOR_SIZE..=L::MAX_SECTOR_SIZE).contains(&s) && s.is_power_of_two()
            })
            .unwrap_or(512);
        let read_len = usize::from(sectsize).min(usize::try_from(media.len()).unwrap_or(0));
        let mut buf = vec![0u8; read_len];
        media.read(0, &mut buf)?;
        let sb = Self::parse(&buf, media.len())?;
        if sb.crc_ok == Some(false) {
            warnings.push(
                "XFS_SB_CHECKSUM_BAD primary v5 superblock failed CRC32C verification.".into(),
            );
        }
        if sb.needs_repair() {
            warnings.push("NEEDS_RECOVERY v5 superblock has NEEDSREPAIR flag set.".into());
        }
        if sb.versionnum & L::SB_VERSION_DIRV2BIT == 0 {
            warnings
                .push("XFS_DIRV1_UNSUPPORTED legacy directory v1 format is not supported.".into());
        }
        Ok(sb)
    }

    /// Read the primary superblock at byte 0, automatically falling back to a validated
    /// secondary `XFSB` AG1 superblock when sector 0 is zeroed, corrupt, or fails v5 CRC32C.
    pub(crate) fn read_primary_or_backup(
        media: &mut impl Media,
        warnings: &mut Vec<String>,
    ) -> Result<Self> {
        let mut primary_warnings = Vec::new();
        match Self::read_primary(media, &mut primary_warnings) {
            Ok(sb) => {
                if sb.crc_ok == Some(false)
                    && sb.agcount >= 2
                    && let Ok(mut backup) = sb.read_backup(media, 1)
                    && backup.crc_ok == Some(true)
                    && backup.rootino != 0
                    && backup.rootino != u64::MAX
                {
                    backup.superblock_source = "backup_fallback";
                    warnings.extend(primary_warnings);
                    warnings.push(
                        "FALLBACK_BACKUP_SUPERBLOCK primary v5 XFS superblock failed CRC32C; recovered using backup AG1 superblock."
                            .into(),
                    );
                    if backup.needs_repair() {
                        warnings
                            .push("NEEDS_RECOVERY v5 superblock has NEEDSREPAIR flag set.".into());
                    }
                    return Ok(backup);
                }
                warnings.extend(primary_warnings);
                Ok(sb)
            }
            Err(primary_err) => {
                let Some(backup) =
                    Self::find_backup_at(media.len(), |at, buf| media.read(at, buf).ok())
                else {
                    return Err(primary_err);
                };
                warnings.push(
                    "FALLBACK_BACKUP_SUPERBLOCK primary XFS superblock at sector 0 is missing or corrupted; recovered using backup AG1 superblock."
                        .into(),
                );
                if backup.needs_repair() {
                    warnings.push("NEEDS_RECOVERY v5 superblock has NEEDSREPAIR flag set.".into());
                }
                if backup.versionnum & L::SB_VERSION_DIRV2BIT == 0 {
                    warnings.push(
                        "XFS_DIRV1_UNSUPPORTED legacy directory v1 format is not supported.".into(),
                    );
                }
                Ok(backup)
            }
        }
    }

    /// Scan bounded candidate AG1 offsets for a valid secondary `XFSB` superblock.
    ///
    /// Verifies `agblocks * blocksize == candidate_offset`, `agcount >= 2`, a populated
    /// `sb_rootino`, and v5 CRC32C when `version == 5`. Marks `superblock_source` as
    /// `"backup_fallback"`.
    pub(crate) fn find_backup_at<F>(volume_len: u64, mut read_at: F) -> Option<Self>
    where
        F: FnMut(u64, &mut [u8]) -> Option<()>,
    {
        if volume_len < 4096 {
            return None;
        }
        const MAX_BACKUP_PROBES: usize = 1024;
        let mut seen = std::collections::BTreeSet::new();
        let mut exhausted = false;
        let mut try_off = |off: u64, exhausted: &mut bool| -> Option<Self> {
            if off < 512 || off.checked_add(512).is_none_or(|e| e > volume_len) {
                return None;
            }
            if seen.len() >= MAX_BACKUP_PROBES {
                *exhausted = true;
                return None;
            }
            if !seen.insert(off) {
                return None;
            }
            parse_backup_candidate(volume_len, off, &mut read_at)
        };

        // Tier 1: powers of two (16 KiB .. 1 TiB).
        for shift in 14..=40u32 {
            let off = 1u64 << shift;
            if off >= volume_len {
                break;
            }
            if let Some(sb) = try_off(off, &mut exhausted) {
                return Some(sb);
            }
        }
        // Tier 2: common AG counts dividing the volume length.
        for agcount in [2u64, 3, 4, 5, 6, 8, 12, 16, 32] {
            let floor_off = (volume_len / agcount) & !511u64;
            if let Some(sb) = try_off(floor_off, &mut exhausted) {
                return Some(sb);
            }
            for bs in [4096u64, 512] {
                let ceil_off = (volume_len / bs).div_ceil(agcount).saturating_mul(bs);
                if let Some(sb) = try_off(ceil_off, &mut exhausted) {
                    return Some(sb);
                }
            }
        }
        // Tier 3: bounded 64 KiB aligned scan (first 16 MiB), then 1 MiB scan (up to 512 MiB).
        let fine_end = volume_len.min(16u64 << 20);
        let mut off = 64u64 << 10;
        while off < fine_end && !exhausted {
            if let Some(sb) = try_off(off, &mut exhausted) {
                return Some(sb);
            }
            off = off.saturating_add(64u64 << 10);
        }
        let coarse_end = volume_len.min(512u64 << 20);
        let mut off = 16u64 << 20;
        while off < coarse_end && !exhausted {
            if let Some(sb) = try_off(off, &mut exhausted) {
                return Some(sb);
            }
            off = off.saturating_add(1u64 << 20);
        }
        None
    }

    /// Read the backup superblock from sector 0 of allocation group `agno`.
    pub(crate) fn read_backup(&self, media: &mut impl Media, agno: u32) -> Result<Self> {
        let off = self
            .ag_offset(agno)
            .ok_or_else(|| invalid(format!("AG {agno} is out of range")))?;
        let mut buf = vec![0u8; usize::from(self.sectsize)];
        media.read(off, &mut buf)?;
        let mut sb = Self::parse(&buf, media.len())?;
        sb.superblock_source = if agno == 0 { "primary" } else { "backup" };
        Ok(sb)
    }

    /// True when the essential geometry and identity of a backup superblock match `self`.
    ///
    /// Middle AG secondary superblocks written by `mkfs.xfs` may legitimately retain
    /// `NULLFSINO` (`u64::MAX`, or `0` on legacy `mkfs.xfs`) for `sb_rootino` because
    /// `mkfs.xfs` only rewrites AG 0, AG 1, and AG `agcount - 1` after root inode allocation.
    pub(crate) fn matches_geometry(&self, other: &Self) -> bool {
        self.version == other.version
            && self.blocksize == other.blocksize
            && self.sectsize == other.sectsize
            && self.inodesize == other.inodesize
            && self.dblocks == other.dblocks
            && self.agblocks == other.agblocks
            && self.agcount == other.agcount
            && (self.rootino == other.rootino || other.rootino == u64::MAX || other.rootino == 0)
            && self.logstart == other.logstart
            && self.logblocks == other.logblocks
            && self.uuid == other.uuid
    }
}

/// Read and strictly validate one candidate AG1 backup XFS superblock at `off`.
fn parse_backup_candidate<F>(volume_len: u64, off: u64, read_at: &mut F) -> Option<Superblock>
where
    F: FnMut(u64, &mut [u8]) -> Option<()>,
{
    let mut peek = [0u8; 512];
    read_at(off, &mut peek)?;
    if be32(&peek, L::SB_MAGICNUM) != Some(L::SB_MAGIC) {
        return None;
    }
    let sectsize = be16(&peek, L::SB_SECTSIZE)?;
    if !(L::MIN_SECTOR_SIZE..=L::MAX_SECTOR_SIZE).contains(&sectsize) || !sectsize.is_power_of_two()
    {
        return None;
    }
    let mut sb = if sectsize > 512 {
        let sector_bytes = u64::from(sectsize);
        if off.checked_add(sector_bytes)? > volume_len {
            return None;
        }
        let mut full = vec![0u8; usize::from(sectsize)];
        read_at(off, &mut full)?;
        Superblock::parse(&full, volume_len).ok()?
    } else {
        Superblock::parse(&peek, volume_len).ok()?
    };
    if sb.agcount < 2 {
        return None;
    }
    let ag_bytes = u64::from(sb.agblocks).checked_mul(u64::from(sb.blocksize))?;
    if ag_bytes != off {
        return None;
    }
    if sb.is_v5() && sb.crc_ok != Some(true) {
        return None;
    }
    if sb.rootino == 0 || sb.rootino == u64::MAX {
        return None;
    }
    sb.superblock_source = "backup_fallback";
    Some(sb)
}
