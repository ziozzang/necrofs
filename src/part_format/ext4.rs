//! Pure-Rust Ext4 formatter (4 KiB blocks, `EXTENTS`, `64BIT`, `FLEX_BG`, `METADATA_CSUM`).
//!
//! Follows the public Linux kernel Ext4 on-disk format documentation. Every metadata checksum
//! (superblock, backup superblocks, BGDTs, block/inode bitmaps, inodes, and dir tails `-12`)
//! uses CRC32C via `crate::fs_ext::kernel_crc32c`.

use super::{FormatPlan, FsType, clear_signatures, too_small, uuid_v4_be, zero_range};
use crate::error::{Error, Result};
use crate::fs_ext::{kernel_crc32c, layout::*};
use crate::part_resize::SliceIo;
use chrono::Utc;

const BLOCK_SIZE: u32 = 4096;
const BLOCK_SIZE_U64: u64 = 4096;
const LOG_BLOCK_SIZE_4K: u32 = 2;
const BPG: u32 = 32_768; // 8 * 4096 bits = 128 MiB per group
const INODE_BYTES: u16 = 256;
const DESC_BYTES: u16 = 64;
const EXTRA_ISIZE: u16 = 32;
const FIRST_INO: u32 = 11;
const MIN_EXT4_BYTES: u64 = 2 << 20;
const LABEL_MAX_BYTES: usize = 16;

// Feature flags.
const COMPAT_EXT_ATTR: u32 = 0x0008;
const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_FLEX_BG: u32 = 0x0200;
const RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const RO_COMPAT_LARGE_FILE: u32 = 0x0002;
const RO_COMPAT_HUGE_FILE: u32 = 0x0008;
const RO_COMPAT_DIR_NLINK: u32 = 0x0020;
const RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;

const EXT4_VALID_FS: u16 = 0x0001;
const EXT4_ERRORS_CONTINUE: u16 = 1;
const EXT4_BG_INODE_ZEROED: u16 = 0x0004;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xf30a;
const EXT4_FT_DIR: u8 = 2;
const EXT4_CHECKSUM_CRC32C: u8 = 1;
const EXT4_FLAGS_SIGNED_HASH: u32 = 0x0001;
const DX_HASH_HALF_MD4: u8 = 1;

const MODE_ROOT: u16 = 0o040755;
const MODE_LOST_FOUND: u16 = 0o040700;

// Superblock offsets beyond `crate::fs_ext::layout`.
const SB_R_BLOCKS_LO: usize = 0x08;
const SB_FREE_BLOCKS_LO: usize = 0x0c;
const SB_FREE_INODES: usize = 0x10;
const SB_FRAGS_PER_GROUP: usize = 0x24;
const SB_WTIME: usize = 0x30;
const SB_MAX_MNT_COUNT: usize = 0x36;
const SB_FIRST_INO: usize = 0x54;
const SB_LASTCHECK: usize = 0x40;
const SB_LAST_MOUNTED: usize = 0x88;
const SB_HASH_SEED: usize = 0xec;
const SB_DEF_HASH_VERSION: usize = 0xfc;
const SB_MKFS_TIME: usize = 0x108;
const SB_R_BLOCKS_HI: usize = 0x154;
const SB_FREE_BLOCKS_HI: usize = 0x158;
const SB_MIN_EXTRA_ISIZE: usize = 0x15c;
const SB_WANT_EXTRA_ISIZE: usize = 0x15e;
const SB_FLAGS: usize = 0x160;
const SB_LOG_GROUPS_PER_FLEX: usize = 0x174;
const SB_CHECKSUM_TYPE: usize = 0x175;
const SB_CHECKSUM: usize = 0x3fc;

// Group descriptor offsets (64-byte descriptors).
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

// Inode offsets beyond `crate::fs_ext::layout`.
const I_BLOCKS_LO: usize = 0x1c;
const I_CHECKSUM_LO: usize = 0x7c;
const I_CHECKSUM_HI: usize = 0x82;

struct GroupMeta {
    group: u64,
    first_block: u64,
    blocks_in_group: u64,
    has_backup: bool,
    block_bitmap: u64,
    inode_bitmap: u64,
    inode_table: u64,
    used_blocks: u64,
    used_inodes: u32,
    used_dirs: u32,
    itable_unused: u32,
}

struct Ext4Layout {
    sector_size: u32,
    total_blocks: u64,
    gdt_blocks: u64,
    inodes_per_group: u32,
    itable_blocks: u64,
    total_inodes: u32,
    reserved_blocks: u64,
    root_dir_block: u64,
    lost_found_block: u64,
    free_blocks: u64,
    free_inodes: u32,
    uuid: [u8; 16],
    uuid_str: String,
    hash_seed: [u8; 16],
    label: Option<String>,
    group_meta: Vec<GroupMeta>,
}

fn has_sparse_backup(group: u64) -> bool {
    if group == 0 || group == 1 {
        return true;
    }
    [3u64, 5, 7].iter().any(|&base| {
        let mut n = group;
        while n > 1 && n.is_multiple_of(base) {
            n /= base;
        }
        n == 1
    })
}

fn validate_label(label: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > LABEL_MAX_BYTES {
        return Err(Error::Usage(format!(
            "Ext4 volume label '{raw}' exceeds {LABEL_MAX_BYTES} bytes"
        )));
    }
    if trimmed.contains('\0') {
        return Err(Error::Usage(
            "Ext4 volume label cannot contain NUL bytes".into(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn choose_layout(
    sector_size: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<Ext4Layout> {
    let clean_label = validate_label(label)?;
    if part_len < MIN_EXT4_BYTES {
        return Err(too_small(format!(
            "Ext4 (4 KiB blocks) requires at least 2 MiB, got {part_len} B"
        )));
    }
    let total_blocks = part_len / BLOCK_SIZE_U64;
    let groups = total_blocks.div_ceil(u64::from(BPG));
    let gdt_bytes = groups
        .checked_mul(u64::from(DESC_BYTES))
        .ok_or_else(|| Error::Invalid("Ext4 GDT size overflow".into()))?;
    let gdt_blocks = gdt_bytes.div_ceil(BLOCK_SIZE_U64);

    // Choose inodes_per_group as a multiple of 16 (whole 4 KiB inode-table blocks of 256 B inodes).
    let inodes_per_block = BLOCK_SIZE / u32::from(INODE_BYTES); // 16
    let bytes_per_inode = 16_384u64;
    let target_total_inodes = (total_blocks * BLOCK_SIZE_U64 / bytes_per_inode).max(64);
    let ipg_raw = target_total_inodes
        .div_ceil(groups)
        .clamp(u64::from(inodes_per_block), 8_192);
    let mut inodes_per_group = (ipg_raw.next_multiple_of(u64::from(inodes_per_block))) as u32;
    // Cap so even a small group 0 has plenty of space left after metadata + root + lost+found.
    let min_group0_overhead = 1 + gdt_blocks + 2 + 2; // sb + gdt + 2 bitmaps + root + lost+found
    let max_itable_blocks = total_blocks.saturating_sub(min_group0_overhead + 16);
    while u64::from(inodes_per_group) / u64::from(inodes_per_block) > max_itable_blocks
        && inodes_per_group > inodes_per_block
    {
        inodes_per_group -= inodes_per_block;
    }
    let itable_blocks = u64::from(inodes_per_group) / u64::from(inodes_per_block);
    let total_inodes = inodes_per_group
        .checked_mul(u32::try_from(groups).map_err(|_| Error::Invalid("too many groups".into()))?)
        .ok_or_else(|| Error::Invalid("Ext4 inode count overflow".into()))?;

    let mut group_meta = Vec::with_capacity(groups as usize);
    let mut root_dir_block = 0u64;
    let mut lost_found_block = 0u64;
    let mut total_free_blocks = 0u64;
    let mut total_free_inodes = 0u32;

    for g in 0..groups {
        let first_block = g * u64::from(BPG);
        let blocks_in_group = (total_blocks - first_block).min(u64::from(BPG));
        let has_backup = has_sparse_backup(g);
        let sb_gdt = if has_backup { 1 + gdt_blocks } else { 0 };
        let block_bitmap = first_block + sb_gdt;
        let inode_bitmap = block_bitmap + 1;
        let inode_table = inode_bitmap + 1;
        let base_used = sb_gdt + 2 + itable_blocks;
        let extra = if g == 0 {
            root_dir_block = inode_table + itable_blocks;
            lost_found_block = root_dir_block + 1;
            2u64
        } else {
            0
        };
        let used_blocks = base_used + extra;
        if used_blocks >= blocks_in_group {
            return Err(too_small(format!(
                "Ext4 group {g} has only {blocks_in_group} blocks, needs > {used_blocks} for metadata"
            )));
        }
        let used_inodes = if g == 0 { FIRST_INO } else { 0 };
        let used_dirs = if g == 0 { 2 } else { 0 };
        total_free_blocks += blocks_in_group - used_blocks;
        total_free_inodes += inodes_per_group - used_inodes;
        group_meta.push(GroupMeta {
            group: g,
            first_block,
            blocks_in_group,
            has_backup,
            block_bitmap,
            inode_bitmap,
            inode_table,
            used_blocks,
            used_inodes,
            used_dirs,
            itable_unused: inodes_per_group - used_inodes,
        });
    }

    let (uuid, uuid_str) = uuid_v4_be(&entropy);
    let mut hash_seed = [0u8; 16];
    for (i, b) in hash_seed.iter_mut().enumerate() {
        *b = entropy[i].wrapping_add(0x5a).rotate_left((i % 7) as u32);
    }

    Ok(Ext4Layout {
        sector_size,
        total_blocks,
        gdt_blocks,
        inodes_per_group,
        itable_blocks,
        total_inodes,
        reserved_blocks: total_blocks / 20,
        root_dir_block,
        lost_found_block,
        free_blocks: total_free_blocks,
        free_inodes: total_free_inodes,
        uuid,
        uuid_str,
        hash_seed,
        label: clean_label,
        group_meta,
    })
}

fn to_plan(l: &Ext4Layout, part_len: u64) -> FormatPlan {
    FormatPlan {
        filesystem: FsType::Ext4.as_str().into(),
        sector_size: l.sector_size,
        partition_bytes: part_len,
        unit_size: BLOCK_SIZE,
        unit_kind: "block",
        total_units: l.total_blocks,
        volume_label: l.label.clone(),
        volume_id: l.uuid_str.clone(),
        gpt_type_guid: FsType::Ext4.gpt_type_guid(),
        mbr_type_byte: format!("0x{:02X}", FsType::Ext4.mbr_type_byte()),
        warnings: Vec::new(),
    }
}

pub(super) fn plan(
    sector_size: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let layout = choose_layout(sector_size, part_len, label, entropy)?;
    Ok(to_plan(&layout, part_len))
}

fn p16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn p32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn p64_split(b: &mut [u8], lo_at: usize, hi_at: usize, v: u64) {
    p32(b, lo_at, v as u32);
    p32(b, hi_at, (v >> 32) as u32);
}

fn set_bit(bm: &mut [u8], idx: usize) {
    if let Some(byte) = bm.get_mut(idx / 8) {
        *byte |= 1u8 << (idx % 8);
    }
}

fn csum_superblock(sb: &mut [u8]) {
    let sum = kernel_crc32c(u32::MAX, &sb[..SB_CHECKSUM]);
    p32(sb, SB_CHECKSUM, sum);
}

fn csum_group_desc(seed: u32, group: u32, gd: &mut [u8]) {
    let mut sum = kernel_crc32c(seed, &group.to_le_bytes());
    sum = kernel_crc32c(sum, &gd[..BG_CHECKSUM]);
    sum = kernel_crc32c(sum, &[0, 0]);
    sum = kernel_crc32c(sum, &gd[BG_CHECKSUM + 2..]);
    p16(gd, BG_CHECKSUM, sum as u16);
}

fn csum_inode(seed: u32, ino: u32, inode: &mut [u8]) {
    let generation = u32::from_le_bytes(inode[I_GENERATION..I_GENERATION + 4].try_into().unwrap());
    let mut sum = kernel_crc32c(seed, &ino.to_le_bytes());
    sum = kernel_crc32c(sum, &generation.to_le_bytes());
    sum = kernel_crc32c(sum, &inode[..I_CHECKSUM_LO]);
    sum = kernel_crc32c(sum, &[0, 0]);
    sum = kernel_crc32c(sum, &inode[I_CHECKSUM_LO + 2..I_CHECKSUM_HI]);
    sum = kernel_crc32c(sum, &[0, 0]);
    sum = kernel_crc32c(sum, &inode[I_CHECKSUM_HI + 2..]);
    p16(inode, I_CHECKSUM_LO, sum as u16);
    p16(inode, I_CHECKSUM_HI, (sum >> 16) as u16);
}

fn csum_dir_block(seed: u32, ino: u32, generation: u32, blk: &mut [u8]) {
    let tail = blk.len() - 12;
    p32(&mut blk[tail..], 0, 0);
    p16(&mut blk[tail..], 4, 12);
    blk[tail + 6] = 0;
    blk[tail + 7] = 0xde;
    let mut sum = kernel_crc32c(seed, &ino.to_le_bytes());
    sum = kernel_crc32c(sum, &generation.to_le_bytes());
    sum = kernel_crc32c(sum, &blk[..tail]);
    let end = blk.len();
    p32(&mut blk[end - 4..], 0, sum);
}

fn build_superblock(l: &Ext4Layout, group_nr: u16, now: u32) -> [u8; SUPER_SIZE] {
    let mut sb = [0u8; SUPER_SIZE];
    p32(&mut sb, INODES, l.total_inodes);
    p64_split(&mut sb, BLOCKS_LO, BLOCKS_HI, l.total_blocks);
    p64_split(&mut sb, SB_R_BLOCKS_LO, SB_R_BLOCKS_HI, l.reserved_blocks);
    p64_split(&mut sb, SB_FREE_BLOCKS_LO, SB_FREE_BLOCKS_HI, l.free_blocks);
    p32(&mut sb, SB_FREE_INODES, l.free_inodes);
    p32(&mut sb, FIRST_DATA, 0);
    p32(&mut sb, LOG_BLOCK_SIZE, LOG_BLOCK_SIZE_4K);
    p32(&mut sb, LOG_CLUSTER_SIZE, LOG_BLOCK_SIZE_4K);
    p32(&mut sb, BLOCKS_PER_GROUP, BPG);
    p32(&mut sb, SB_FRAGS_PER_GROUP, BPG);
    p32(&mut sb, INODES_PER_GROUP, l.inodes_per_group);
    p32(&mut sb, SB_WTIME, now);
    p16(&mut sb, SB_MAX_MNT_COUNT, u16::MAX);
    p16(&mut sb, MAGIC, 0xef53);
    p16(&mut sb, STATE, EXT4_VALID_FS);
    p16(&mut sb, ERRORS, EXT4_ERRORS_CONTINUE);
    p32(&mut sb, SB_LASTCHECK, now);
    p32(&mut sb, CREATOR_OS, 0); // Linux
    p32(&mut sb, REVISION, 1);
    p32(&mut sb, SB_FIRST_INO, FIRST_INO);
    p16(&mut sb, INODE_SIZE, INODE_BYTES);
    p16(&mut sb, BLOCK_GROUP_NR, group_nr);
    p32(&mut sb, COMPAT, COMPAT_EXT_ATTR);
    p32(
        &mut sb,
        INCOMPAT,
        INCOMPAT_FILETYPE | INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG,
    );
    p32(
        &mut sb,
        RO_COMPAT,
        RO_COMPAT_SPARSE_SUPER
            | RO_COMPAT_LARGE_FILE
            | RO_COMPAT_HUGE_FILE
            | RO_COMPAT_DIR_NLINK
            | RO_COMPAT_EXTRA_ISIZE
            | RO_COMPAT_METADATA_CSUM,
    );
    sb[UUID..UUID + 16].copy_from_slice(&l.uuid);
    if let Some(ref name) = l.label {
        sb[VOLUME_NAME..VOLUME_NAME + name.len()].copy_from_slice(name.as_bytes());
    }
    sb[SB_LAST_MOUNTED] = 0;
    sb[SB_HASH_SEED..SB_HASH_SEED + 16].copy_from_slice(&l.hash_seed);
    sb[SB_DEF_HASH_VERSION] = DX_HASH_HALF_MD4;
    p16(&mut sb, DESC_SIZE, DESC_BYTES);
    p32(&mut sb, SB_MKFS_TIME, now);
    p16(&mut sb, SB_MIN_EXTRA_ISIZE, EXTRA_ISIZE);
    p16(&mut sb, SB_WANT_EXTRA_ISIZE, EXTRA_ISIZE);
    p32(&mut sb, SB_FLAGS, EXT4_FLAGS_SIGNED_HASH);
    sb[SB_LOG_GROUPS_PER_FLEX] = 4;
    sb[SB_CHECKSUM_TYPE] = EXT4_CHECKSUM_CRC32C;
    csum_superblock(&mut sb);
    sb
}

fn build_dir_inode(
    seed: u32,
    ino: u32,
    mode: u16,
    links: u16,
    phys_block: u64,
    generation: u32,
    now: u32,
) -> [u8; INODE_BYTES as usize] {
    let mut inode = [0u8; INODE_BYTES as usize];
    p16(&mut inode, I_MODE, mode);
    p16(&mut inode, I_UID, 0);
    p32(&mut inode, I_SIZE_LO, BLOCK_SIZE);
    p32(&mut inode, I_ATIME, now);
    p32(&mut inode, I_CTIME, now);
    p32(&mut inode, I_MTIME, now);
    p32(&mut inode, I_DTIME, 0);
    p16(&mut inode, I_GID, 0);
    p16(&mut inode, I_LINKS, links);
    // 512-byte sector count for one 4 KiB block.
    p32(&mut inode, I_BLOCKS_LO, BLOCK_SIZE / 512);
    p32(&mut inode, I_FLAGS, EXT4_EXTENTS_FL);
    // Depth-0 extent tree root inside i_block[0..60].
    p16(&mut inode, I_BLOCK + EH_MAGIC, EXT4_EXTENT_MAGIC);
    p16(&mut inode, I_BLOCK + EH_ENTRIES, 1);
    p16(&mut inode, I_BLOCK + EH_MAX, 4);
    p16(&mut inode, I_BLOCK + EH_DEPTH, 0);
    let e0 = I_BLOCK + EH_BYTES;
    p32(&mut inode, e0 + EE_LOGICAL, 0);
    p16(&mut inode, e0 + EE_LEN, 1);
    p16(&mut inode, e0 + EE_HI, (phys_block >> 32) as u16);
    p32(&mut inode, e0 + EE_LO, phys_block as u32);
    p32(&mut inode, I_GENERATION, generation);
    p16(&mut inode, I_EXTRA_SIZE, EXTRA_ISIZE);
    p32(&mut inode, I_CRTIME, now);
    csum_inode(seed, ino, &mut inode);
    inode
}

fn write_dirent(buf: &mut [u8], pos: usize, ino: u32, rec_len: u16, ft: u8, name: &[u8]) {
    p32(buf, pos + DE_INODE, ino);
    p16(buf, pos + DE_RECORD, rec_len);
    buf[pos + DE_NAME_LEN] = name.len() as u8;
    buf[pos + DE_FILE_TYPE] = ft;
    buf[pos + DE_NAME..pos + DE_NAME + name.len()].copy_from_slice(name);
}

pub(super) fn format(
    io: &mut SliceIo,
    sector_size: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let l = choose_layout(sector_size, part_len, label, entropy)?;
    let now = Utc::now().timestamp().max(0) as u32;
    let seed = kernel_crc32c(u32::MAX, &l.uuid);

    clear_signatures(io, part_len)?;

    let gdt_total_bytes = (l.gdt_blocks * BLOCK_SIZE_U64) as usize;
    let mut gdt = vec![0u8; gdt_total_bytes];
    let bb_bytes = (BPG / 8) as usize; // 4096 bytes
    let ib_bytes = (l.inodes_per_group / 8) as usize;

    // Zero all group metadata areas first and construct bitmaps + group descriptors.
    for gm in &l.group_meta {
        let meta_len = (gm.used_blocks) * BLOCK_SIZE_U64;
        zero_range(io, gm.first_block * BLOCK_SIZE_U64, meta_len)?;

        // Block bitmap: mark all metadata blocks (and root + lost+found in group 0) plus padding beyond blocks_in_group.
        let mut bb = vec![0u8; bb_bytes];
        for b in 0..gm.used_blocks as usize {
            set_bit(&mut bb, b);
        }
        for b in gm.blocks_in_group as usize..BPG as usize {
            set_bit(&mut bb, b);
        }
        let bb_csum = kernel_crc32c(seed, &bb);
        io.write_at(gm.block_bitmap * BLOCK_SIZE_U64, &bb)?;

        // Inode bitmap: in group 0 mark inodes 1..=11 (bits 0..11).
        let mut ib = vec![0u8; ib_bytes];
        for i in 0..gm.used_inodes as usize {
            set_bit(&mut ib, i);
        }
        let ib_csum = kernel_crc32c(seed, &ib);
        let mut ib_block = vec![0xffu8; BLOCK_SIZE as usize];
        ib_block[..ib_bytes].copy_from_slice(&ib);
        io.write_at(gm.inode_bitmap * BLOCK_SIZE_U64, &ib_block)?;

        let gd_off = gm.group as usize * usize::from(DESC_BYTES);
        let gd = &mut gdt[gd_off..gd_off + usize::from(DESC_BYTES)];
        p64_split(
            gd,
            BG_BLOCK_BITMAP,
            BG_BLOCK_BITMAP + BG_HIGH_DELTA,
            gm.block_bitmap,
        );
        p64_split(
            gd,
            BG_INODE_BITMAP,
            BG_INODE_BITMAP + BG_HIGH_DELTA,
            gm.inode_bitmap,
        );
        p64_split(
            gd,
            BG_INODE_TABLE,
            BG_INODE_TABLE + BG_HIGH_DELTA,
            gm.inode_table,
        );
        let free_b = gm.blocks_in_group - gm.used_blocks;
        p16(gd, BG_FREE_BLOCKS_LO, free_b as u16);
        p16(gd, BG_FREE_BLOCKS_HI, (free_b >> 16) as u16);
        let free_i = l.inodes_per_group - gm.used_inodes;
        p16(gd, BG_FREE_INODES_LO, free_i as u16);
        p16(gd, BG_FREE_INODES_HI, (free_i >> 16) as u16);
        p16(gd, BG_USED_DIRS_LO, gm.used_dirs as u16);
        p16(gd, BG_USED_DIRS_HI, (gm.used_dirs >> 16) as u16);
        p16(gd, BG_FLAGS, EXT4_BG_INODE_ZEROED);
        p16(gd, BG_BLOCK_BITMAP_CSUM_LO, bb_csum as u16);
        p16(gd, BG_BLOCK_BITMAP_CSUM_HI, (bb_csum >> 16) as u16);
        p16(gd, BG_INODE_BITMAP_CSUM_LO, ib_csum as u16);
        p16(gd, BG_INODE_BITMAP_CSUM_HI, (ib_csum >> 16) as u16);
        p16(gd, BG_ITABLE_UNUSED_LO, gm.itable_unused as u16);
        p16(gd, BG_ITABLE_UNUSED_HI, (gm.itable_unused >> 16) as u16);
        csum_group_desc(seed, gm.group as u32, gd);
    }

    // Write primary and sparse backup superblocks + GDT copies.
    for gm in &l.group_meta {
        if !gm.has_backup {
            continue;
        }
        let sb = build_superblock(&l, gm.group as u16, now);
        if gm.group == 0 {
            io.write_at(SUPER_OFFSET, &sb)?;
            io.write_at(BLOCK_SIZE_U64, &gdt)?;
        } else {
            let mut sb_blk = vec![0u8; BLOCK_SIZE as usize];
            sb_blk[..SUPER_SIZE].copy_from_slice(&sb);
            io.write_at(gm.first_block * BLOCK_SIZE_U64, &sb_blk)?;
            io.write_at((gm.first_block + 1) * BLOCK_SIZE_U64, &gdt)?;
        }
    }

    // Write root inode (2) and lost+found inode (11) in group 0's inode table.
    let itable0_off = l.group_meta[0].inode_table * BLOCK_SIZE_U64;
    let isz = u64::from(INODE_BYTES);
    let root_gen = 0u32;
    let lf_gen = 1u32;
    let root_ino = build_dir_inode(seed, 2, MODE_ROOT, 3, l.root_dir_block, root_gen, now);
    let lf_ino = build_dir_inode(
        seed,
        11,
        MODE_LOST_FOUND,
        2,
        l.lost_found_block,
        lf_gen,
        now,
    );
    io.write_at(itable0_off + isz, &root_ino)?;
    io.write_at(itable0_off + 10 * isz, &lf_ino)?;

    // Write root directory block (`.`, `..`, `lost+found`, tail CRC32C).
    let mut root_blk = vec![0u8; BLOCK_SIZE as usize];
    write_dirent(&mut root_blk, 0, 2, 12, EXT4_FT_DIR, b".");
    write_dirent(&mut root_blk, 12, 2, 12, EXT4_FT_DIR, b"..");
    write_dirent(
        &mut root_blk,
        24,
        11,
        (BLOCK_SIZE - 12 - 24) as u16,
        EXT4_FT_DIR,
        b"lost+found",
    );
    csum_dir_block(seed, 2, root_gen, &mut root_blk);
    io.write_at(l.root_dir_block * BLOCK_SIZE_U64, &root_blk)?;

    // Write lost+found directory block (`.`, `..`, tail CRC32C).
    let mut lf_blk = vec![0u8; BLOCK_SIZE as usize];
    write_dirent(&mut lf_blk, 0, 11, 12, EXT4_FT_DIR, b".");
    write_dirent(
        &mut lf_blk,
        12,
        2,
        (BLOCK_SIZE - 12 - 12) as u16,
        EXT4_FT_DIR,
        b"..",
    );
    csum_dir_block(seed, 11, lf_gen, &mut lf_blk);
    io.write_at(l.lost_found_block * BLOCK_SIZE_U64, &lf_blk)?;

    // Keep unused helper reference clear.
    let _ = l.itable_blocks;
    Ok(to_plan(&l, part_len))
}
