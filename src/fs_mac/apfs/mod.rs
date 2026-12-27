//! APFS container superblock (`NXSB`), Fletcher-64 checksum, checkpoint ring scanning,
//! volume superblock (`APSB`), and encryption state detection.
//!
//! Layout follows Apple's public "Apple File System Reference" specification.
use crate::error::Result;
use crate::fs_mac::{Media, invalid, layout::apfs as L, le32, le64, read_vec};
use serde::Serialize;

/// Compute the APFS Fletcher-64 checksum stored in `obj_phys_t.o_cksum` (offset 0..8).
pub(crate) fn compute_fletcher64(block: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    let body = block.get(8..).unwrap_or(&[]);
    for chunk in body.as_chunks::<4>().0 {
        let word = u64::from(u32::from_le_bytes(*chunk));
        sum1 = (sum1 + word) % 0xFFFF_FFFF;
        sum2 = (sum2 + sum1) % 0xFFFF_FFFF;
    }
    let check1 = 0xFFFF_FFFF - ((sum1 + sum2) % 0xFFFF_FFFF);
    let check2 = 0xFFFF_FFFF - ((sum1 + check1) % 0xFFFF_FFFF);
    (check2 << 32) | check1
}

/// Verify an APFS physical object block's Fletcher-64 checksum.
pub(crate) fn verify_fletcher64(block: &[u8]) -> bool {
    if block.len() < L::OBJ_HDR_SIZE || !block.len().is_multiple_of(4) {
        return false;
    }
    let Some(stored) = le64(block, L::OBJ_CKSUM) else {
        return false;
    };
    if stored == 0 || stored == u64::MAX {
        return false;
    }
    compute_fletcher64(block) == stored
}

/// Common 32-byte `obj_phys_t` header.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ObjHeader {
    pub xid: u64,
    pub obj_type: u32,
}

impl ObjHeader {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < L::OBJ_HDR_SIZE {
            return None;
        }
        Some(Self {
            xid: le64(b, L::OBJ_XID)?,
            obj_type: le32(b, L::OBJ_TYPE)? & L::OBJECT_TYPE_MASK,
        })
    }
}

/// Quick head-byte probe for an APFS container superblock (`NXSB` at offset 0x20).
pub(crate) fn probe_head(head: &[u8]) -> bool {
    if head.len() < L::NX_MIN_SIZE {
        return false;
    }
    if le32(head, L::NX_MAGIC_OFF) != Some(L::NX_MAGIC) {
        return false;
    }
    let Some(bs) = le32(head, L::NX_BLOCK_SIZE) else {
        return false;
    };
    if !(512..=L::MAX_BLOCK_SIZE).contains(&bs) || !bs.is_power_of_two() {
        return false;
    }
    if head.len() >= bs as usize {
        return verify_fletcher64(&head[..bs as usize]);
    }
    // Head slice shorter than one full block: still check structural consistency.
    le64(head, L::NX_BLOCK_COUNT).is_some_and(|c| c > 0)
        && le32(head, L::NX_MAX_FILE_SYSTEMS)
            .is_some_and(|n| n > 0 && n <= L::NX_MAX_FS_LIMIT as u32)
}

/// Parsed `nx_superblock_t` container superblock.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct ContainerSuperblock {
    pub paddr: u64,
    pub xid: u64,
    pub block_size: u32,
    pub block_count: u64,
    pub uuid: String,
    pub xp_desc_base: u64,
    pub xp_desc_blocks: u32,
    pub xp_desc_index: u32,
    pub xp_desc_len: u32,
    pub xp_data_base: u64,
    pub xp_data_blocks: u32,
    pub spaceman_oid: u64,
    pub omap_oid: u64,
    pub fs_oids: Vec<u64>,
}

impl ContainerSuperblock {
    pub(crate) fn parse(block: &[u8], paddr: u64, region_len: u64) -> Option<Self> {
        if block.len() < L::NX_MIN_SIZE || !verify_fletcher64(block) {
            return None;
        }
        let hdr = ObjHeader::parse(block)?;
        if hdr.obj_type != L::OBJ_TYPE_NX_SUPERBLOCK {
            return None;
        }
        if le32(block, L::NX_MAGIC_OFF)? != L::NX_MAGIC {
            return None;
        }
        let block_size = le32(block, L::NX_BLOCK_SIZE)?;
        if !(512..=L::MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two() {
            return None;
        }
        if block.len() < block_size as usize {
            return None;
        }
        let block_count = le64(block, L::NX_BLOCK_COUNT)?;
        if block_count == 0 {
            return None;
        }
        let total_bytes = block_count.checked_mul(u64::from(block_size))?;
        if total_bytes > region_len {
            return None;
        }
        let max_fs = (le32(block, L::NX_MAX_FILE_SYSTEMS)? as usize).min(L::NX_MAX_FS_LIMIT);
        let mut fs_oids = Vec::new();
        for i in 0..max_fs {
            let off = L::NX_FS_OID.checked_add(i.checked_mul(8)?)?;
            if off + 8 > block.len() {
                break;
            }
            let oid = le64(block, off)?;
            if oid != 0 {
                fs_oids.push(oid);
            }
        }
        let uuid = format_uuid(block.get(L::NX_UUID..L::NX_UUID + 16)?);
        Some(Self {
            paddr,
            xid: hdr.xid,
            block_size,
            block_count,
            uuid,
            xp_desc_base: le64(block, L::NX_XP_DESC_BASE)?,
            xp_desc_blocks: le32(block, L::NX_XP_DESC_BLOCKS)?,
            xp_desc_index: le32(block, L::NX_XP_DESC_INDEX)?,
            xp_desc_len: le32(block, L::NX_XP_DESC_LEN)?,
            xp_data_base: le64(block, L::NX_XP_DATA_BASE)?,
            xp_data_blocks: le32(block, L::NX_XP_DATA_BLOCKS)?,
            spaceman_oid: le64(block, L::NX_SPACEMAN_OID)?,
            omap_oid: le64(block, L::NX_OMAP_OID)?,
            fs_oids,
        })
    }
}

/// Parsed `apfs_superblock_t` volume superblock.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct VolumeSuperblock {
    pub xid: u64,
    pub fs_index: u32,
    pub vol_uuid: String,
    pub name: String,
    pub fs_flags: u64,
    pub crypto_cpflags: u32,
    pub encrypted: bool,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub extentref_tree_oid: u64,
    pub snap_meta_tree_oid: u64,
    pub snap_meta_ext_obj_id: u64,
    pub num_files: u64,
    pub num_dirs: u64,
    pub num_snapshots: u64,
    pub last_mod_time: u64,
    pub unmount_time: u64,
}

impl VolumeSuperblock {
    pub(crate) fn parse(block: &[u8]) -> Option<Self> {
        if block.len() < L::APSB_MIN_SIZE || !verify_fletcher64(block) {
            return None;
        }
        let hdr = ObjHeader::parse(block)?;
        if hdr.obj_type != L::OBJ_TYPE_FS || le32(block, L::APSB_MAGIC_OFF)? != L::APFS_MAGIC {
            return None;
        }
        let fs_flags = le64(block, L::APSB_FS_FLAGS)?;
        let crypto_cpflags = le32(block, L::APSB_META_CRYPTO_CPFLAGS).unwrap_or(0);
        // Per Apple File System Reference: `APFS_FS_UNENCRYPTED` (0x1) explicitly marks an
        // unencrypted volume. Real macOS `newfs_apfs` / `hdiutil -fs APFS` routinely sets
        // `APFS_FS_UNENCRYPTED | APFS_FS_ONEKEY` (0x9) on unencrypted desktop volumes, so
        // `APFS_FS_ONEKEY` alone must not override `APFS_FS_UNENCRYPTED`.
        let encrypted = (fs_flags & L::APFS_FS_UNENCRYPTED) == 0;
        let name_raw = block.get(L::APSB_VOLNAME..L::APSB_VOLNAME + L::APSB_VOLNAME_LEN)?;
        let end = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        let name = crate::fs_mac::normalize_mac_name(
            String::from_utf8_lossy(&name_raw[..end]).into_owned(),
        );
        let snap_meta_ext_obj_id = le64(block, L::APSB_SNAP_META_EXT_OID).unwrap_or(0);
        Some(Self {
            xid: hdr.xid,
            fs_index: le32(block, L::APSB_FS_INDEX)?,
            vol_uuid: format_uuid(block.get(L::APSB_VOL_UUID..L::APSB_VOL_UUID + 16)?),
            name,
            fs_flags,
            crypto_cpflags,
            encrypted,
            omap_oid: le64(block, L::APSB_OMAP_OID)?,
            root_tree_oid: le64(block, L::APSB_ROOT_TREE_OID)?,
            extentref_tree_oid: le64(block, L::APSB_EXTENTREF_TREE_OID)?,
            snap_meta_tree_oid: le64(block, L::APSB_SNAP_META_TREE_OID)?,
            snap_meta_ext_obj_id,
            num_files: le64(block, L::APSB_NUM_FILES)?,
            num_dirs: le64(block, L::APSB_NUM_DIRS)?,
            num_snapshots: le64(block, L::APSB_NUM_SNAPSHOTS)?,
            last_mod_time: le64(block, L::APSB_LAST_MOD_TIME)?,
            unmount_time: le64(block, L::APSB_UNMOUNT_TIME)?,
        })
    }

    /// True if `apfs_meta_crypto` header contains non-zero encryption metadata (for diagnostics).
    pub(crate) fn crypto_note(&self) -> Option<&'static str> {
        if !self.encrypted {
            return None;
        }
        if self.fs_flags & L::APFS_FS_ONEKEY != 0 {
            Some("single-key (FileVault / software) encrypted APFS volume")
        } else if self.fs_flags & L::APFS_FS_SPACES_KEYBAG != 0 || self.crypto_cpflags != 0 {
            Some("encrypted APFS volume (keybag or hardware-wrapped keys)")
        } else {
            Some("encrypted APFS volume (APFS_FS_UNENCRYPTED flag is clear)")
        }
    }
}

/// Read one container block of size `block_size` at physical block `paddr`.
pub(crate) fn read_block(
    media: &mut impl Media,
    block_size: u32,
    block_count: u64,
    paddr: u64,
) -> Result<Vec<u8>> {
    if paddr >= block_count {
        return Err(invalid(format!(
            "APFS physical block {paddr} is past container end ({block_count})"
        )));
    }
    let off = paddr
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| invalid("APFS block offset overflow"))?;
    read_vec(
        media,
        off,
        u64::from(block_size),
        u64::from(L::MAX_BLOCK_SIZE),
    )
}

/// Scan block 0 and every valid `NXSB` checkpoint in the checkpoint descriptor ring.
/// Returns all valid superblocks sorted by `xid` descending (index 0 = latest live checkpoint).
pub(crate) fn load_checkpoints(media: &mut impl Media) -> Result<Vec<ContainerSuperblock>> {
    // Probe block size from block 0 (`NXSB`).
    let head = read_vec(media, 0, 512.min(media.len()), 512)?;
    if head.len() < L::NX_MIN_SIZE || le32(&head, L::NX_MAGIC_OFF) != Some(L::NX_MAGIC) {
        return Err(invalid("no APFS NXSB container superblock at block 0"));
    }
    let block_size = le32(&head, L::NX_BLOCK_SIZE)
        .filter(|&bs| (512..=L::MAX_BLOCK_SIZE).contains(&bs) && bs.is_power_of_two())
        .ok_or_else(|| invalid("invalid APFS container block size"))?;
    let blk0 = read_vec(
        media,
        0,
        u64::from(block_size),
        u64::from(L::MAX_BLOCK_SIZE),
    )?;
    let base_nx = ContainerSuperblock::parse(&blk0, 0, media.len())
        .ok_or_else(|| invalid("APFS block 0 NXSB failed Fletcher-64 checksum or bounds"))?;

    let mut checkpoints = vec![base_nx.clone()];
    // Skip high-bit virtual-flag values (only contiguous physical descriptor rings are scanned).
    let desc_is_physical = (base_nx.xp_desc_blocks & 0x8000_0000) == 0;
    let desc_blocks = if desc_is_physical {
        usize::try_from(base_nx.xp_desc_blocks)
            .unwrap_or(0)
            .min(L::MAX_CHECKPOINTS)
    } else {
        0
    };
    let desc_base = base_nx.xp_desc_base;
    if desc_blocks > 0 && desc_base < base_nx.block_count {
        for i in 0..desc_blocks {
            let paddr = desc_base.saturating_add(i as u64);
            if paddr == 0 || paddr >= base_nx.block_count {
                continue;
            }
            let Ok(raw) = read_block(media, block_size, base_nx.block_count, paddr) else {
                continue;
            };
            if let Some(nx) = ContainerSuperblock::parse(&raw, paddr, media.len()) {
                // Keep at most one superblock per xid (prefer higher descriptor slot if duplicated).
                if !checkpoints
                    .iter()
                    .any(|c| c.xid == nx.xid && c.paddr == nx.paddr)
                {
                    checkpoints.push(nx);
                }
            }
        }
    }
    checkpoints.sort_by(|a, b| b.xid.cmp(&a.xid).then_with(|| b.paddr.cmp(&a.paddr)));
    checkpoints.dedup_by_key(|c| c.xid);
    Ok(checkpoints)
}

/// Optional checkpoint map lookup (maps ephemeral OIDs stored in the checkpoint data area to
/// physical block addresses), keyed by `(oid, subtype)` — only used when an ephemeral OID isn't
/// already resolved via the container object map.
#[allow(dead_code)]
pub(crate) fn read_checkpoint_map(
    media: &mut impl Media,
    nx: &ContainerSuperblock,
) -> Vec<(u64, u64)> {
    let mut map = Vec::new();
    let count = usize::from(nx.xp_desc_len.min(64) as u16);
    if nx.xp_desc_blocks == 0 || nx.xp_desc_base >= nx.block_count {
        return map;
    }
    for i in 0..count {
        let rel = (nx.xp_desc_index as u64 + i as u64) % u64::from(nx.xp_desc_blocks);
        let paddr = nx.xp_desc_base.saturating_add(rel);
        let Ok(raw) = read_block(media, nx.block_size, nx.block_count, paddr) else {
            continue;
        };
        if !verify_fletcher64(&raw) {
            continue;
        }
        let Some(hdr) = ObjHeader::parse(&raw) else {
            continue;
        };
        if hdr.obj_type != L::OBJ_TYPE_CHECKPOINT_MAP || raw.len() < L::CPM_MIN_SIZE {
            continue;
        }
        let n = le32(&raw, L::CPM_COUNT).unwrap_or(0) as usize;
        for j in 0..n {
            let off = L::CPM_MAP + j * L::CPM_ENTRY_SIZE;
            if off + L::CPM_ENTRY_SIZE > raw.len() {
                break;
            }
            if let (Some(oid), Some(pa)) = (
                le64(&raw, off + L::CPM_ENTRY_OID),
                le64(&raw, off + L::CPM_ENTRY_PADDR),
            ) {
                map.push((oid, pa));
            }
        }
    }
    map
}

fn format_uuid(bytes: &[u8]) -> String {
    if bytes.len() != 16 {
        return String::new();
    }
    let hex = |range: std::ops::Range<usize>| -> String {
        bytes[range].iter().map(|b| format!("{b:02x}")).collect()
    };
    format!(
        "{}-{}-{}-{}-{}",
        hex(0..4),
        hex(4..6),
        hex(6..8),
        hex(8..10),
        hex(10..16)
    )
}

pub(crate) mod decmpfs;
pub(crate) mod fs_tree;
pub(crate) mod omap;
pub(crate) mod volume;
