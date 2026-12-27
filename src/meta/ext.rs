//! Ext2/Ext3/Ext4 volume metadata inspection and safe mount-free editing.
//!
//! Layout strictly follows public Linux kernel Ext4 on-disk format documentation:
//! - Superblock at byte `1024` (size `1024` bytes), magic `0xEF53` at `0x38`.
//! - `s_state` at `0x3A` (`u16` LE): `1` = `EXT2_VALID_FS`, `2` = `EXT2_ERROR_FS`.
//! - `s_feature_compat` at `0x5C`, `s_feature_incompat` at `0x60`, `s_feature_ro_compat` at `0x64`.
//! - `s_uuid` at `0x68` (16 bytes, RFC 4122 big-endian order).
//! - `s_volume_name` at `0x78` (16 bytes, UTF-8 NUL-padded).
//! - `s_checksum_seed` at `0x270` (`u32` LE, active when `INCOMPAT_CSUM_SEED` `0x2000` is set).
//! - `s_checksum` at `0x3FC` (`u32` LE, `kernel_crc32c(u32::MAX, &sb[..0x3FC])`).

use super::{
    EditPlan, FieldEdit, FsMetaInfo, Patch, format_uuid_rfc4122, parse_uuid_rfc4122,
    random_uuid_rfc4122,
};
use crate::error::{Error, Result};
use crate::fs_ext::kernel_crc32c;
use crate::fs_ext::layout::*;

const STATE_OFF: usize = 0x3A;
const VOLUME_NAME_OFF: usize = 0x78;
const VOLUME_NAME_LEN: usize = 16;
const SB_BACKUP_GROUPS: usize = 0x24C;
const SB_CHECKSUM_TYPE: usize = 0x175;
const SB_CHECKSUM: usize = 0x3FC;

const EXT4_VALID_FS: u16 = 0x0001;
const EXT4_ERROR_FS: u16 = 0x0002;

const COMPAT_HAS_JOURNAL: u32 = 0x0004;
const COMPAT_SPARSE_SUPER2: u32 = 0x0200;

const INCOMPAT_RECOVER: u32 = 0x0004;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;

const RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;

const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

fn put_le16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put_le32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn fs_kind(compat: u32, incompat: u32, ro_compat: u32) -> &'static str {
    if incompat & (INCOMPAT_EXTENTS | INCOMPAT_64BIT) != 0
        || ro_compat & RO_COMPAT_METADATA_CSUM != 0
    {
        "ext4"
    } else if compat & COMPAT_HAS_JOURNAL != 0 {
        "ext3"
    } else {
        "ext2"
    }
}

fn read_label(sb: &[u8]) -> Option<String> {
    let raw = sb.get(VOLUME_NAME_OFF..VOLUME_NAME_OFF + VOLUME_NAME_LEN)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&raw[..end]).into_owned())
}

fn has_backup_group(sb: &[u8], group: u64) -> bool {
    let compat = le32(sb, COMPAT).unwrap_or(0);
    let ro_compat = le32(sb, RO_COMPAT).unwrap_or(0);
    if compat & COMPAT_SPARSE_SUPER2 != 0 {
        let b0 = u64::from(le32(sb, SB_BACKUP_GROUPS).unwrap_or(0));
        let b1 = u64::from(le32(sb, SB_BACKUP_GROUPS + 4).unwrap_or(0));
        return group != 0 && (group == b0 || group == b1);
    }
    if group == 0 {
        return false;
    }
    ro_compat & RO_COMPAT_SPARSE_SUPER == 0
        || group == 1
        || [3u64, 5, 7].iter().any(|&base| {
            let mut n = group;
            while n > 1 && n.is_multiple_of(base) {
                n /= base;
            }
            n == 1
        })
}

fn update_sb_checksum(sb: &mut [u8]) {
    let ro_compat = le32(sb, RO_COMPAT).unwrap_or(0);
    if ro_compat & RO_COMPAT_METADATA_CSUM != 0 {
        let sum = kernel_crc32c(u32::MAX, &sb[..SB_CHECKSUM]);
        put_le32(sb, SB_CHECKSUM, sum);
    }
}

fn parse_sb_geometry(sb: &[u8], region_len: u64) -> Result<(u32, u64, u32, u32, u64)> {
    if le16(sb, MAGIC)? != 0xEF53 {
        return Err(Error::Invalid("missing Ext signature 0xEF53".into()));
    }
    let log = le32(sb, LOG_BLOCK_SIZE)?;
    if log > 6 {
        return Err(Error::Invalid(format!("invalid Ext log_block_size {log}")));
    }
    let block_size = 1024u32 << log;
    let incompat = le32(sb, INCOMPAT)?;
    let wide = incompat & INCOMPAT_64BIT != 0;
    let lo = u64::from(le32(sb, BLOCKS_LO)?);
    let hi = if wide {
        u64::from(le32(sb, BLOCKS_HI)?)
    } else {
        0
    };
    let block_count = (hi << 32) | lo;
    let first_data = le32(sb, FIRST_DATA)?;
    let bpg = le32(sb, BLOCKS_PER_GROUP)?;
    if bpg == 0 || block_count <= u64::from(first_data) {
        return Err(Error::Invalid("invalid Ext superblock geometry".into()));
    }
    let total_bytes = block_count
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| Error::Invalid("Ext filesystem size overflow".into()))?;
    if total_bytes > region_len {
        return Err(Error::Invalid(
            "Ext filesystem exceeds region length".into(),
        ));
    }
    let groups = (block_count - u64::from(first_data)).div_ceil(u64::from(bpg));
    Ok((block_size, block_count, first_data, bpg, groups))
}

/// Check whether a region begins with an Ext2/3/4 superblock at byte 1024.
pub(crate) fn probe(region_len: u64, read_at: &impl Fn(u64, &mut [u8]) -> Result<()>) -> bool {
    if region_len < SUPER_OFFSET + SUPER_SIZE as u64 {
        return false;
    }
    let mut sb = [0u8; SUPER_SIZE];
    read_at(SUPER_OFFSET, &mut sb).is_ok()
        && le16(&sb, MAGIC).ok() == Some(0xEF53)
        && parse_sb_geometry(&sb, region_len).is_ok()
}

/// Inspect whether the internal JBD2 journal superblock has `s_start == 0`.
/// Returns `Ok(true)` if clean (or no internal journal), `Ok(false)` if dirty.
fn journal_is_clean(
    sb: &[u8],
    block_size: u32,
    first_data: u32,
    bpg: u32,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> bool {
    let compat = le32(sb, COMPAT).unwrap_or(0);
    let incompat = le32(sb, INCOMPAT).unwrap_or(0);
    if incompat & INCOMPAT_RECOVER != 0 {
        return false;
    }
    if compat & COMPAT_HAS_JOURNAL == 0 {
        return true;
    }
    let j_ino = le32(sb, JOURNAL_INO).unwrap_or(0);
    if j_ino == 0 {
        return true;
    }
    let inodes_per_group = le32(sb, INODES_PER_GROUP).unwrap_or(0);
    if inodes_per_group == 0 {
        return false;
    }
    let rev = le32(sb, REVISION).unwrap_or(0);
    let inode_size = if rev == 0 {
        128u16
    } else {
        le16(sb, INODE_SIZE).unwrap_or(0)
    };
    let wide = incompat & INCOMPAT_64BIT != 0;
    let desc_size = if wide {
        le16(sb, DESC_SIZE).unwrap_or(32)
    } else {
        32
    };
    if inode_size < 128 || desc_size < 32 {
        return false;
    }
    let group = (j_ino - 1) / inodes_per_group;
    let index = (j_ino - 1) % inodes_per_group;
    let bs = u64::from(block_size);
    let gdt_blk = u64::from(first_data) + 1;
    let gd_off = gdt_blk * bs + u64::from(group) * u64::from(desc_size);
    if gd_off + u64::from(desc_size) > region_len {
        return false;
    }
    let mut gd = vec![0u8; usize::from(desc_size)];
    if read_at(gd_off, &mut gd).is_err() {
        return false;
    }
    let it_lo = u64::from(le32(&gd, BG_INODE_TABLE).unwrap_or(0));
    let it_hi = if wide && gd.len() >= 0x2C {
        u64::from(le32(&gd, BG_HIGH_DELTA + BG_INODE_TABLE).unwrap_or(0))
    } else {
        0
    };
    let it_blk = (it_hi << 32) | it_lo;
    let ino_off = it_blk * bs + u64::from(index) * u64::from(inode_size);
    if ino_off + 128 > region_len {
        return false;
    }
    let mut inode = [0u8; 128];
    if read_at(ino_off, &mut inode).is_err() {
        return false;
    }
    let mode = le16(&inode, I_MODE).unwrap_or(0);
    if mode & S_IFMT != S_IFREG {
        return false;
    }
    let flags = le32(&inode, I_FLAGS).unwrap_or(0);
    let j_first_blk = if flags & EXT4_EXTENTS_FL != 0 {
        if le16(&inode, I_BLOCK + EH_MAGIC).unwrap_or(0) != EXT4_EXTENT_MAGIC {
            return false;
        }
        let entries = le16(&inode, I_BLOCK + EH_ENTRIES).unwrap_or(0);
        let depth = le16(&inode, I_BLOCK + EH_DEPTH).unwrap_or(0);
        if entries == 0 || depth != 0 {
            // Walk only depth-0/1 cleanly; for depth >= 1 read root index block.
            if entries == 0 || depth > 2 {
                return false;
            }
            let mut cur_lo = u64::from(le32(&inode, I_BLOCK + EH_BYTES + EE_HI).unwrap_or(0));
            let mut cur_blk = (u64::from(le16(&inode, I_BLOCK + EH_BYTES + EI_HI).unwrap_or(0))
                << 32)
                | u64::from(le32(&inode, I_BLOCK + EH_BYTES + EI_LO).unwrap_or(0));
            let mut d = depth;
            while d > 0 {
                let off = cur_blk.saturating_mul(bs);
                if off + 24 > region_len {
                    return false;
                }
                let mut node = [0u8; 24];
                if read_at(off, &mut node).is_err()
                    || le16(&node, EH_MAGIC).unwrap_or(0) != EXT4_EXTENT_MAGIC
                {
                    return false;
                }
                if le16(&node, EH_ENTRIES).unwrap_or(0) == 0 {
                    return false;
                }
                d -= 1;
                if d == 0 {
                    let hi = u64::from(le16(&node, EH_BYTES + EE_HI).unwrap_or(0));
                    let lo = u64::from(le32(&node, EH_BYTES + EE_LO).unwrap_or(0));
                    cur_lo = (hi << 32) | lo;
                } else {
                    let hi = u64::from(le16(&node, EH_BYTES + EI_HI).unwrap_or(0));
                    let lo = u64::from(le32(&node, EH_BYTES + EI_LO).unwrap_or(0));
                    cur_blk = (hi << 32) | lo;
                }
            }
            cur_lo
        } else {
            let hi = u64::from(le16(&inode, I_BLOCK + EH_BYTES + EE_HI).unwrap_or(0));
            let lo = u64::from(le32(&inode, I_BLOCK + EH_BYTES + EE_LO).unwrap_or(0));
            (hi << 32) | lo
        }
    } else {
        u64::from(le32(&inode, I_BLOCK).unwrap_or(0))
    };
    let _ = bpg;
    if j_first_blk == 0 || j_first_blk.saturating_mul(bs) + 64 > region_len {
        return false;
    }
    let mut jsb = [0u8; 64];
    if read_at(j_first_blk * bs, &mut jsb).is_err() {
        return false;
    }
    if be32(&jsb, 0).unwrap_or(0) != J_MAGIC {
        return false;
    }
    // JBD2 superblock s_start == 0 means the journal is completely checkpointed / clean.
    be32(&jsb, J_START).unwrap_or(1) == 0
}

pub(crate) fn inspect(
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<FsMetaInfo> {
    let mut sb = [0u8; SUPER_SIZE];
    read_at(SUPER_OFFSET, &mut sb)?;
    let (block_size, _blocks, first_data, bpg, _groups) = parse_sb_geometry(&sb, region_len)?;
    let compat = le32(&sb, COMPAT)?;
    let incompat = le32(&sb, INCOMPAT)?;
    let ro_compat = le32(&sb, RO_COMPAT)?;
    let state = le16(&sb, STATE_OFF)?;
    let uuid_raw = field::<16>(&sb, UUID)?;
    let needs_recovery = incompat & INCOMPAT_RECOVER != 0;
    let j_clean = journal_is_clean(&sb, block_size, first_data, bpg, region_len, read_at);
    let dirty =
        (state & EXT4_VALID_FS == 0) || (state & EXT4_ERROR_FS != 0) || needs_recovery || !j_clean;
    let dirty_reason = if needs_recovery {
        Some("INCOMPAT_RECOVER flag is set; journal needs replay".into())
    } else if !j_clean {
        Some("internal JBD2 journal has pending transactions".into())
    } else if state & EXT4_ERROR_FS != 0 {
        Some("EXT4_ERROR_FS flag is set in s_state".into())
    } else if state & EXT4_VALID_FS == 0 {
        Some("EXT2_VALID_FS bit is cleared in s_state".into())
    } else {
        None
    };

    let mut warnings = Vec::new();
    if ro_compat & RO_COMPAT_METADATA_CSUM != 0 {
        let stored = le32(&sb, SB_CHECKSUM)?;
        let calc = kernel_crc32c(u32::MAX, &sb[..SB_CHECKSUM]);
        if stored != calc {
            warnings.push("EXT_SB_CHECKSUM_BAD primary superblock CRC32C mismatch".into());
        }
    }
    if incompat & INCOMPAT_CSUM_SEED != 0 {
        warnings
            .push("EXT_CSUM_SEED_ACTIVE metadata checksum seed is decoupled from s_uuid".into());
    }

    Ok(FsMetaInfo {
        filesystem: fs_kind(compat, incompat, ro_compat).into(),
        fs_version: None,
        label: read_label(&sb),
        uuid: Some(format_uuid_rfc4122(&uuid_raw)),
        uuid_kind: Some("uuid".into()),
        dirty: Some(dirty),
        dirty_reason,
        max_label_len: Some(VOLUME_NAME_LEN),
        label_charset: Some("utf-8 bytes (max 16)".into()),
        warnings,
        editable_fields: vec!["label".into(), "uuid".into(), "clear_dirty".into()],
    })
}

pub(crate) fn plan_edit(
    region_start: u64,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    label: Option<&str>,
    uuid: Option<&str>,
    clear_dirty: bool,
) -> Result<EditPlan> {
    let mut sb = [0u8; SUPER_SIZE];
    read_at(SUPER_OFFSET, &mut sb)?;
    let (block_size, _blocks, first_data, bpg, groups) = parse_sb_geometry(&sb, region_len)?;
    let compat = le32(&sb, COMPAT)?;
    let incompat = le32(&sb, INCOMPAT)?;
    let ro_compat = le32(&sb, RO_COMPAT)?;
    let fs_name = fs_kind(compat, incompat, ro_compat).to_owned();
    let has_meta_csum = ro_compat & RO_COMPAT_METADATA_CSUM != 0;
    if has_meta_csum && sb[SB_CHECKSUM_TYPE] != 1 {
        return Err(Error::Output(format!(
            "UNSUPPORTED_FEATURE: unsupported Ext metadata checksum type {}",
            sb[SB_CHECKSUM_TYPE]
        )));
    }

    let mut new_label_bytes = None;
    let mut new_uuid_bytes = None;
    let mut warnings = Vec::new();
    let mut edits = Vec::new();

    if let Some(name) = label {
        if name.contains('\0') {
            return Err(Error::Usage(
                "Ext volume label must not contain NUL bytes".into(),
            ));
        }
        if name.len() > VOLUME_NAME_LEN {
            return Err(Error::Usage(format!(
                "Ext volume label '{}' is {} UTF-8 bytes (maximum is {VOLUME_NAME_LEN} bytes)",
                name,
                name.len()
            )));
        }
        let mut raw = [0u8; VOLUME_NAME_LEN];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        new_label_bytes = Some((name.to_owned(), raw));
    }

    let old_uuid = field::<16>(&sb, UUID)?;
    if let Some(u) = uuid {
        let parsed = if u.eq_ignore_ascii_case("random") {
            random_uuid_rfc4122()
        } else {
            parse_uuid_rfc4122(u)?
        };
        new_uuid_bytes = Some(parsed);
    }

    let mut set_csum_seed: Option<u32> = None;
    if new_uuid_bytes.is_some() && has_meta_csum && (incompat & INCOMPAT_CSUM_SEED == 0) {
        let seed = kernel_crc32c(u32::MAX, &old_uuid);
        set_csum_seed = Some(seed);
        warnings.push(
            "Enabled INCOMPAT_CSUM_SEED with old UUID CRC32C seed so existing metadata checksums remain valid.".into(),
        );
    }

    if clear_dirty {
        if incompat & INCOMPAT_RECOVER != 0 {
            return Err(Error::Output(
                "DIRTY_FILESYSTEM: Ext journal needs recovery (INCOMPAT_RECOVER is set); run e2fsck instead of clearing dirty flag".into(),
            ));
        }
        if !journal_is_clean(&sb, block_size, first_data, bpg, region_len, read_at) {
            return Err(Error::Output(
                "DIRTY_FILESYSTEM: Ext internal JBD2 journal is not clean; run e2fsck instead of clearing dirty flag".into(),
            ));
        }
    }

    let old_label = read_label(&sb);
    let old_state = le16(&sb, STATE_OFF)?;

    let apply_to_sb = |buf: &mut [u8]| {
        if let Some((_, raw)) = &new_label_bytes {
            buf[VOLUME_NAME_OFF..VOLUME_NAME_OFF + VOLUME_NAME_LEN].copy_from_slice(raw);
        }
        if let Some(new_u) = new_uuid_bytes {
            if let Some(seed) = set_csum_seed {
                put_le32(buf, CHECKSUM_SEED, seed);
                let inc = le32(buf, INCOMPAT).unwrap_or(0) | INCOMPAT_CSUM_SEED;
                put_le32(buf, INCOMPAT, inc);
            }
            buf[UUID..UUID + 16].copy_from_slice(&new_u);
        }
        if clear_dirty {
            put_le16(buf, STATE_OFF, EXT4_VALID_FS);
        }
        update_sb_checksum(buf);
    };

    let mut primary_new = sb;
    apply_to_sb(&mut primary_new);

    let mut patches = Vec::new();
    let mut primary_offsets = Vec::new();
    let primary_abs = region_start + SUPER_OFFSET;
    primary_offsets.push((
        primary_abs,
        SUPER_SIZE as u64,
        "Ext primary superblock".to_owned(),
    ));
    patches.push(Patch {
        offset: primary_abs,
        bytes: primary_new.to_vec(),
        label: "Ext primary superblock".into(),
    });

    let bs = u64::from(block_size);
    for group in 1..groups {
        if !has_backup_group(&sb, group) {
            continue;
        }
        let rel_off = (u64::from(first_data) + group * u64::from(bpg)).saturating_mul(bs);
        if rel_off.saturating_add(SUPER_SIZE as u64) > region_len {
            break;
        }
        let mut bsb = [0u8; SUPER_SIZE];
        if read_at(rel_off, &mut bsb).is_err() {
            warnings.push(format!(
                "Skipped unreadable backup superblock in group {group}"
            ));
            continue;
        }
        if le16(&bsb, MAGIC).ok() != Some(0xEF53) {
            continue;
        }
        let bg_nr = le16(&bsb, BLOCK_GROUP_NR).unwrap_or(u16::MAX);
        if u64::from(bg_nr) != group {
            continue;
        }
        apply_to_sb(&mut bsb);
        let abs = region_start + rel_off;
        let lbl = format!("Ext backup superblock (group {group})");
        primary_offsets.push((abs, SUPER_SIZE as u64, lbl.clone()));
        patches.push(Patch {
            offset: abs,
            bytes: bsb.to_vec(),
            label: lbl,
        });
    }

    if let Some((new_name, _)) = new_label_bytes {
        edits.push(FieldEdit {
            field: "label".into(),
            before: old_label,
            after: (!new_name.is_empty()).then_some(new_name),
            ranges: primary_offsets.clone(),
        });
    }
    if let Some(new_u) = new_uuid_bytes {
        edits.push(FieldEdit {
            field: "uuid".into(),
            before: Some(format_uuid_rfc4122(&old_uuid)),
            after: Some(format_uuid_rfc4122(&new_u)),
            ranges: primary_offsets.clone(),
        });
    }
    if clear_dirty {
        edits.push(FieldEdit {
            field: "dirty".into(),
            before: Some((old_state != EXT4_VALID_FS).to_string()),
            after: Some("false".into()),
            ranges: primary_offsets,
        });
    }

    Ok((fs_name, edits, patches, warnings))
}
