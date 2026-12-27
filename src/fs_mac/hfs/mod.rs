//! HFS+ and HFSX volume header parsing, HFS wrapper handling, and allocation bitmap.
//!
//! Layout follows Apple Technical Note TN1150 ("HFS Plus Volume Format").
use super::{MacKind, Media, be16, be32, be64, invalid, layout::hfs as L, read_vec};
use crate::error::Result;
use serde::Serialize;

/// Parsed `HFSPlusForkData` descriptor (data fork, resource fork, or special file).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ForkData {
    pub logical_size: u64,
    pub total_blocks: u32,
    pub extents: [(u32, u32); L::FORK_INLINE_EXTENT_COUNT],
}

impl ForkData {
    pub(crate) fn parse(b: &[u8], at: usize) -> Option<Self> {
        let slice = b.get(at..at.checked_add(L::FORK_SIZE)?)?;
        let logical_size = be64(slice, L::FORK_LOGICAL_SIZE)?;
        let total_blocks = be32(slice, L::FORK_TOTAL_BLOCKS)?;
        let mut extents = [(0u32, 0u32); L::FORK_INLINE_EXTENT_COUNT];
        for (i, slot) in extents.iter_mut().enumerate() {
            let off = L::FORK_EXTENTS + i * L::EXTENT_DESC_SIZE;
            *slot = (be32(slice, off)?, be32(slice, off + 4)?);
        }
        Some(Self {
            logical_size,
            total_blocks,
            extents,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.logical_size == 0
    }
}

/// Parsed HFS+ or HFSX Volume Header.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct VolumeHeader {
    pub kind: MacKind,
    /// Byte offset inside the region where the HFS+/HFSX volume begins (nonzero for HFS wrapper).
    pub volume_offset: u64,
    /// Total byte length of the embedded HFS+/HFSX volume (or the whole region).
    pub volume_len: u64,
    /// `"primary"` or `"alternate"`.
    pub header_source: &'static str,
    pub version: u16,
    pub attributes: u32,
    pub journaled: bool,
    pub unmounted_cleanly: bool,
    pub journal_info_block: u32,
    pub create_date: u32,
    pub modify_date: u32,
    pub file_count: u32,
    pub folder_count: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub next_catalog_id: u32,
    #[serde(skip)]
    pub allocation_file: ForkData,
    #[serde(skip)]
    pub extents_file: ForkData,
    #[serde(skip)]
    pub catalog_file: ForkData,
    #[serde(skip)]
    pub attributes_file: ForkData,
}

impl VolumeHeader {
    /// Convert an allocation block index into its byte offset inside the reader region.
    pub(crate) fn block_byte_offset(&self, block: u32) -> Option<u64> {
        if block >= self.total_blocks {
            return None;
        }
        let rel = u64::from(block).checked_mul(u64::from(self.block_size))?;
        if rel.checked_add(u64::from(self.block_size))? > self.volume_len {
            return None;
        }
        self.volume_offset.checked_add(rel)
    }

    /// Parse a 512-byte HFS+/HFSX Volume Header, rejecting inconsistent geometry.
    pub(crate) fn parse(
        b: &[u8],
        volume_offset: u64,
        volume_len: u64,
        header_source: &'static str,
    ) -> Option<Self> {
        if b.len() < L::VH_SIZE {
            return None;
        }
        let sig = be16(b, L::VH_SIGNATURE)?;
        let version = be16(b, L::VH_VERSION)?;
        let kind = match (sig, version) {
            (L::SIG_HFS_PLUS, L::VERSION_HFS_PLUS) => MacKind::HfsPlus,
            (L::SIG_HFSX, L::VERSION_HFSX) => MacKind::HfsX,
            _ => return None,
        };
        let block_size = be32(b, L::VH_BLOCK_SIZE)?;
        if block_size < 512 || !block_size.is_power_of_two() || block_size > 1 << 20 {
            return None;
        }
        let total_blocks = be32(b, L::VH_TOTAL_BLOCKS)?;
        if total_blocks == 0 {
            return None;
        }
        let total_bytes = u64::from(total_blocks).checked_mul(u64::from(block_size))?;
        if total_bytes > volume_len {
            return None;
        }
        let attributes = be32(b, L::VH_ATTRIBUTES)?;
        let allocation_file = ForkData::parse(b, L::VH_ALLOCATION_FILE)?;
        let extents_file = ForkData::parse(b, L::VH_EXTENTS_FILE)?;
        let catalog_file = ForkData::parse(b, L::VH_CATALOG_FILE)?;
        let attributes_file = ForkData::parse(b, L::VH_ATTRIBUTES_FILE)?;
        Some(Self {
            kind,
            volume_offset,
            volume_len,
            header_source,
            version,
            attributes,
            journaled: attributes & L::ATTR_JOURNALED != 0,
            unmounted_cleanly: attributes & L::ATTR_UNMOUNTED != 0,
            journal_info_block: be32(b, L::VH_JOURNAL_INFO_BLOCK)?,
            create_date: be32(b, L::VH_CREATE_DATE)?,
            modify_date: be32(b, L::VH_MODIFY_DATE)?,
            file_count: be32(b, L::VH_FILE_COUNT)?,
            folder_count: be32(b, L::VH_FOLDER_COUNT)?,
            block_size,
            total_blocks,
            free_blocks: be32(b, L::VH_FREE_BLOCKS)?,
            next_catalog_id: be32(b, L::VH_NEXT_CATALOG_ID)?,
            allocation_file,
            extents_file,
            catalog_file,
            attributes_file,
        })
    }
}

/// Detect HFS+ or HFSX in a 512-byte Volume Header slice.
pub(crate) fn probe_volume_header(b: &[u8]) -> Option<MacKind> {
    let sig = be16(b, L::VH_SIGNATURE)?;
    let ver = be16(b, L::VH_VERSION)?;
    let bs = be32(b, L::VH_BLOCK_SIZE)?;
    let total = be32(b, L::VH_TOTAL_BLOCKS)?;
    if bs < 512 || !bs.is_power_of_two() || bs > 1 << 20 || total == 0 {
        return None;
    }
    match (sig, ver) {
        (L::SIG_HFS_PLUS, L::VERSION_HFS_PLUS) => Some(MacKind::HfsPlus),
        (L::SIG_HFSX, L::VERSION_HFSX) => Some(MacKind::HfsX),
        _ => None,
    }
}

/// Check if an HFS Wrapper MDB exists at byte 1024 and return `(embedded_offset, embedded_len)`.
fn wrapper_bounds(mdb: &[u8], region_len: u64) -> Option<(u64, u64)> {
    if be16(mdb, 0)? != L::SIG_HFS_WRAPPER {
        return None;
    }
    let embed_sig = be16(mdb, L::MDB_EMBED_SIG)?;
    if embed_sig != L::SIG_HFS_PLUS && embed_sig != L::SIG_HFSX {
        return None;
    }
    let al_blk_siz = u64::from(be32(mdb, L::MDB_AL_BLK_SIZ)?);
    if al_blk_siz == 0 || al_blk_siz % 512 != 0 {
        return None;
    }
    let al_bl_st = u64::from(be16(mdb, L::MDB_AL_BL_ST)?);
    let start_block = u64::from(be16(mdb, L::MDB_EMBED_START)?);
    let block_count = u64::from(be16(mdb, L::MDB_EMBED_COUNT)?);
    if block_count == 0 {
        return None;
    }
    let offset = al_bl_st
        .checked_mul(512)?
        .checked_add(start_block.checked_mul(al_blk_siz)?)?;
    let len = block_count.checked_mul(al_blk_siz)?;
    if offset.checked_add(len)? > region_len {
        return None;
    }
    Some((offset, len))
}

/// Probe the HFS+/HFSX Alternate Volume Header 1024 bytes before the end of a region.
pub(crate) fn probe_alternate_at<F>(region_len: u64, mut read_at: F) -> Option<MacKind>
where
    F: FnMut(u64, &mut [u8]) -> Option<()>,
{
    if region_len < L::ALT_VH_FROM_END + L::VH_SIZE as u64 {
        return None;
    }
    let at = region_len.checked_sub(L::ALT_VH_FROM_END)?;
    let mut alt = [0u8; L::VH_SIZE];
    read_at(at, &mut alt)?;
    let vh = VolumeHeader::parse(&alt, 0, region_len, "alternate")?;
    Some(vh.kind)
}

/// Recognize an HFS+ or HFSX volume (or HFS-wrapped HFS+) in the first bytes of a region.
pub(crate) fn probe_head(head: &[u8]) -> Option<(MacKind, u64)> {
    let at = L::VH_OFFSET as usize;
    let vh = head.get(at..at.checked_add(L::VH_SIZE)?)?;
    if let Some(kind) = probe_volume_header(vh) {
        return Some((kind, 0));
    }
    if let Some((embed_off, embed_len)) = wrapper_bounds(vh, u64::MAX) {
        let off = usize::try_from(embed_off.checked_add(L::VH_OFFSET)?).ok()?;
        let inner = head.get(off..off.checked_add(L::VH_SIZE)?)?;
        let kind = probe_volume_header(inner)?;
        if embed_len >= L::VH_OFFSET + L::VH_SIZE as u64 {
            return Some((kind, embed_off));
        }
    }
    None
}

/// Open the primary Volume Header (checking HFS wrapper if present), falling back to the
/// Alternate Volume Header 1024 bytes before the end of the volume.
pub(crate) fn open_volume_header(
    media: &mut impl Media,
    warnings: &mut Vec<String>,
) -> Result<VolumeHeader> {
    let region_len = media.len();
    if region_len < L::VH_OFFSET + L::VH_SIZE as u64 {
        return Err(invalid("region is too small for an HFS+ volume header"));
    }
    let primary_buf = read_vec(media, L::VH_OFFSET, L::VH_SIZE as u64, L::VH_SIZE as u64)?;
    if let Some(vh) = VolumeHeader::parse(&primary_buf, 0, region_len, "primary") {
        return Ok(vh);
    }
    // Check HFS wrapper MDB pointing to an embedded HFS+/HFSX volume.
    if let Some((embed_off, embed_len)) = wrapper_bounds(&primary_buf, region_len) {
        let vh_at = embed_off
            .checked_add(L::VH_OFFSET)
            .ok_or_else(|| invalid("HFS wrapper offset overflow"))?;
        if vh_at.saturating_add(L::VH_SIZE as u64) <= region_len {
            let inner = read_vec(media, vh_at, L::VH_SIZE as u64, L::VH_SIZE as u64)?;
            if let Some(vh) = VolumeHeader::parse(&inner, embed_off, embed_len, "primary") {
                warnings.push(
                    "HFS_WRAPPER the HFS+/HFSX volume sits inside an HFS wrapper and was read at its embedded offset."
                        .into(),
                );
                return Ok(vh);
            }
        }
        if embed_len >= L::ALT_VH_FROM_END + L::VH_SIZE as u64 {
            let alt_at = embed_off + embed_len - L::ALT_VH_FROM_END;
            let alt = read_vec(media, alt_at, L::VH_SIZE as u64, L::VH_SIZE as u64)?;
            if let Some(vh) = VolumeHeader::parse(&alt, embed_off, embed_len, "alternate") {
                warnings.push(
                    "BACKUP_SUPERBLOCK the primary HFS+ volume header inside the HFS wrapper is damaged; the alternate volume header was used."
                        .into(),
                );
                warnings.push(
                    "FALLBACK_ALTERNATE_VOLUME_HEADER the primary HFS+ volume header inside the HFS wrapper is unusable; recovered using the alternate volume header."
                        .into(),
                );
                return Ok(vh);
            }
        }
    }
    // Fall back to Alternate Volume Header at region_len - 1024.
    if region_len >= L::ALT_VH_FROM_END + L::VH_SIZE as u64 {
        let alt_at = region_len - L::ALT_VH_FROM_END;
        let alt = read_vec(media, alt_at, L::VH_SIZE as u64, L::VH_SIZE as u64)?;
        if let Some(vh) = VolumeHeader::parse(&alt, 0, region_len, "alternate") {
            warnings.push(
                "BACKUP_SUPERBLOCK the primary HFS+ volume header is damaged; the alternate volume header was used."
                    .into(),
            );
            warnings.push(
                "FALLBACK_ALTERNATE_VOLUME_HEADER the primary HFS+ volume header is unusable; recovered using the alternate volume header."
                    .into(),
            );
            return Ok(vh);
        }
    }
    Err(invalid("no valid HFS+ or HFSX volume header found"))
}

/// Big-endian (MSB-first) allocation bitmap per TN1150.
pub(crate) struct AllocationBitmap {
    bytes: Vec<u8>,
    total_blocks: u32,
}

impl AllocationBitmap {
    pub(crate) fn read(
        media: &mut impl Media,
        vh: &VolumeHeader,
        extents: &[(u32, u32)],
    ) -> Result<Self> {
        let needed_bytes = u64::from(vh.total_blocks).div_ceil(8);
        if needed_bytes > L::MAX_ALLOC_BITMAP_BYTES {
            return Err(invalid(format!(
                "HFS+ allocation bitmap of {needed_bytes} bytes exceeds bound"
            )));
        }
        let target = usize::try_from(needed_bytes)
            .map_err(|_| invalid("allocation bitmap size overflow"))?;
        let mut bytes = Vec::with_capacity(target);
        let bs = u64::from(vh.block_size);
        for &(start, count) in extents {
            if count == 0 || bytes.len() >= target {
                continue;
            }
            for i in 0..count {
                if bytes.len() >= target {
                    break;
                }
                let blk = start
                    .checked_add(i)
                    .ok_or_else(|| invalid("allocation file extent overflow"))?;
                let off = vh
                    .block_byte_offset(blk)
                    .ok_or_else(|| invalid("allocation file extent out of range"))?;
                let take = (target - bytes.len()).min(bs as usize);
                let chunk = read_vec(media, off, take as u64, L::MAX_FILE_READ_CHUNK)?;
                bytes.extend_from_slice(&chunk);
            }
        }
        if bytes.len() < target {
            return Err(invalid("HFS+ allocation bitmap is shorter than the volume"));
        }
        Ok(Self {
            bytes,
            total_blocks: vh.total_blocks,
        })
    }

    /// True if allocation block `block` is marked allocated (bit 7 = block 0 in byte 0).
    pub(crate) fn is_allocated(&self, block: u32) -> bool {
        if block >= self.total_blocks {
            return true;
        }
        let byte_idx = (block / 8) as usize;
        let bit = 7 - (block % 8);
        self.bytes
            .get(byte_idx)
            .is_none_or(|b| (b & (1u8 << bit)) != 0)
    }
}

pub(crate) mod btree;
pub(crate) mod catalog;
pub(crate) mod journal;
pub(crate) mod volume;
