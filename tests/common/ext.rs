//! Synthetic Ext4 image builder built purely in memory for wipe/journal integration tests.
//! No `mkfs`, `debugfs`, `mount`, `losetup`, `sudo`, or real devices are ever used.
#![allow(dead_code)]

pub const BS: usize = 4096;
pub const TOTAL_BLOCKS: u64 = 128;
pub const INODE_SIZE: u16 = 256;
pub const INODES_PER_GROUP: u32 = 64;
pub const JOURNAL_INO: u32 = 8;
pub const ROOT_INO: u32 = 2;
pub const LIVE_INO: u32 = 12;
pub const SECRET_INO: u32 = 13;
pub const OTHER_DEL_INO: u32 = 14;
pub const SHARED_DEL_INO: u32 = 15;

pub const GDT_BLK: u64 = 1;
pub const BLOCK_BITMAP_BLK: u64 = 2;
pub const INODE_BITMAP_BLK: u64 = 3;
pub const INODE_TABLE_BLK: u64 = 4; // 4 blocks: 4..8 (64 inodes * 256 bytes = 16 KiB)
pub const ROOT_DIR_BLK: u64 = 8;
pub const JOURNAL_START_BLK: u64 = 9; // 16 blocks: 9..25
pub const JOURNAL_BLOCKS: u32 = 16;

pub const LIVE_DATA_BLK: u64 = 30;
pub const SECRET_DATA_BLK: u64 = 31;
pub const OTHER_DEL_DATA_BLK: u64 = 32;

const UUID: [u8; 16] = [
    0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x01,
];
const J_MAGIC: u32 = 0xc03b_3998;
const S_EXTENTS: u32 = 0x0008_0000;
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;

fn kernel_crc32c(previous: u32, data: &[u8]) -> u32 {
    !crc32c::crc32c_append(!previous, data)
}

fn put_le16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_le32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_be16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn set_bit(bitmap: &mut [u8], idx: usize) {
    bitmap[idx / 8] |= 1 << (idx % 8);
}

#[allow(clippy::too_many_arguments)]
fn write_extent_inode(
    buf: &mut [u8],
    mode: u16,
    size: u64,
    links: u16,
    dtime: u32,
    generation: u32,
    logical_start: u32,
    phys_start: u64,
    len: u16,
) {
    put_le16(buf, 0x00, mode);
    put_le32(buf, 0x04, size as u32);
    put_le32(buf, 0x08, 1_700_000_000); // atime
    put_le32(buf, 0x0c, 1_700_000_100); // ctime
    put_le32(buf, 0x10, 1_700_000_200); // mtime
    put_le32(buf, 0x14, dtime);
    put_le16(buf, 0x1a, links);
    put_le32(buf, 0x1c, u32::from(len) * (BS as u32 / 512)); // i_blocks (512B units)
    put_le32(buf, 0x20, S_EXTENTS);
    // Extent header at 0x28
    put_le16(buf, 0x28, 0xf30a);
    put_le16(buf, 0x2a, 1); // entries
    put_le16(buf, 0x2c, 4); // max
    put_le16(buf, 0x2e, 0); // depth
    // Extent leaf at 0x34
    put_le32(buf, 0x34, logical_start);
    put_le16(buf, 0x38, len);
    put_le16(buf, 0x3a, (phys_start >> 32) as u16);
    put_le32(buf, 0x3c, phys_start as u32);
    put_le32(buf, 0x64, generation);
    put_le32(buf, 0x6c, (size >> 32) as u32);
    put_le16(buf, 0x80, 32); // i_extra_isize
}

fn dir_entry_bytes(ino: u32, name: &[u8], ftype: u8, rec_len: usize) -> Vec<u8> {
    let mut e = vec![0u8; rec_len];
    put_le32(&mut e, 0, ino);
    put_le16(&mut e, 4, rec_len as u16);
    e[6] = name.len() as u8;
    e[7] = ftype;
    e[8..8 + name.len()].copy_from_slice(name);
    e
}

fn build_dir_block(
    seed: u32,
    dir_ino: u32,
    dir_gen: u32,
    entries: &[(u32, &[u8], u8)],
    metadata_csum: bool,
) -> Vec<u8> {
    let mut blk = vec![0u8; BS];
    let limit = if metadata_csum { BS - 12 } else { BS };
    let mut pos = 0usize;
    for (idx, &(ino, name, ftype)) in entries.iter().enumerate() {
        let min_len = (8 + name.len()).next_multiple_of(4);
        let rec_len = if idx + 1 == entries.len() {
            limit - pos
        } else {
            min_len
        };
        let e = dir_entry_bytes(ino, name, ftype, rec_len);
        blk[pos..pos + rec_len].copy_from_slice(&e);
        pos += rec_len;
    }
    if metadata_csum {
        let tail = BS - 12;
        put_le32(&mut blk, tail, 0);
        put_le16(&mut blk, tail + 4, 12);
        blk[tail + 6] = 0;
        blk[tail + 7] = 0xDE;
        let mut sum = kernel_crc32c(seed, &dir_ino.to_le_bytes());
        sum = kernel_crc32c(sum, &dir_gen.to_le_bytes());
        sum = kernel_crc32c(sum, &blk[..BS - 4]);
        put_le32(&mut blk, BS - 4, sum);
    }
    blk
}

fn write_inode_slot(table_blk: &mut [u8], ino: u32, data: &[u8; INODE_SIZE as usize]) {
    let idx = (ino - 1) as usize;
    let off = idx * INODE_SIZE as usize;
    table_blk[off..off + INODE_SIZE as usize].copy_from_slice(data);
}

pub struct ExtFixture {
    pub bytes: Vec<u8>,
    pub live_data: Vec<u8>,
    pub secret_data: Vec<u8>,
    pub other_deleted_data: Vec<u8>,
}

/// Build an Ext4 image with:
/// - `/live.txt` (inode 12, live, block 30)
/// - `/secret.txt` (inode 13, deleted, free block 31 — also in JBD2 inode-table & dir-block copies)
/// - `/other_del.txt` (inode 14, deleted, free block 32 — must stay intact)
/// - `/shared_del.txt` (inode 15, deleted, points to block 30 owned by `/live.txt`)
///
/// `csum_v3`: `true` sets JBD2 `INCOMPAT_CSUM_V3 | INCOMPAT_64BIT` (`18`); `false` sets `CSUM_V2` (`8`).
pub fn build_ext4_image(csum_v3: bool) -> ExtFixture {
    let mut img = vec![0u8; TOTAL_BLOCKS as usize * BS];
    let seed = kernel_crc32c(u32::MAX, &UUID);

    let live_data = b"LIVE-EXT4-FILE-MUST-SURVIVE-INTACT!".repeat(10);
    let secret_data = b"TOP-SECRET-EXT4-TARGET-TO-ZEROFILL!".repeat(10);
    let other_deleted_data = b"OTHER-DELETED-EXT4-MUST-STAY-SAFE!!".repeat(10);

    // 1. Superblock at byte offset 1024 (within block 0).
    let sb = &mut img[1024..2048];
    put_le32(sb, 0x00, INODES_PER_GROUP); // s_inodes_count
    put_le32(sb, 0x04, TOTAL_BLOCKS as u32); // s_blocks_count_lo
    put_le32(sb, 0x0c, 64); // s_free_blocks_count_lo
    put_le32(sb, 0x10, 40); // s_free_inodes_count
    put_le32(sb, 0x14, 0); // s_first_data_block (0 for 4 KiB blocks)
    put_le32(sb, 0x18, 2); // s_log_block_size (4096)
    put_le32(sb, 0x1c, 2); // s_log_cluster_size
    put_le32(sb, 0x20, TOTAL_BLOCKS as u32); // s_blocks_per_group
    put_le32(sb, 0x28, INODES_PER_GROUP); // s_inodes_per_group
    put_le16(sb, 0x38, 0xef53); // s_magic
    put_le16(sb, 0x3a, 1); // s_state (clean)
    put_le32(sb, 0x4c, 1); // s_rev_level (dynamic)
    put_le16(sb, 0x58, INODE_SIZE); // s_inode_size
    put_le32(sb, 0x5c, 4); // s_feature_compat: HAS_JOURNAL
    put_le32(sb, 0x60, 2 | 64 | 128); // incompat: FILETYPE | EXTENT | 64BIT
    put_le32(sb, 0x64, 0x400 | 64); // ro_compat: METADATA_CSUM | EXTRA_ISIZE
    sb[0x68..0x78].copy_from_slice(&UUID);
    put_le32(sb, 0xe0, JOURNAL_INO); // s_journal_inum
    put_le16(sb, 0xfe, 64); // s_desc_size (64-byte descriptors)
    let sb_csum = kernel_crc32c(u32::MAX, &sb[..0x3fc]);
    put_le32(sb, 0x3fc, sb_csum);

    // 2. Group descriptor table at block 1 (64-byte descriptor).
    let gdt = &mut img[GDT_BLK as usize * BS..(GDT_BLK as usize + 1) * BS];
    put_le32(gdt, 0x00, BLOCK_BITMAP_BLK as u32);
    put_le32(gdt, 0x04, INODE_BITMAP_BLK as u32);
    put_le32(gdt, 0x08, INODE_TABLE_BLK as u32);
    let mut gd_crc = kernel_crc32c(seed, &0u32.to_le_bytes());
    gd_crc = kernel_crc32c(gd_crc, &gdt[..0x1e]);
    gd_crc = kernel_crc32c(gd_crc, &[0, 0]);
    gd_crc = kernel_crc32c(gd_crc, &gdt[0x20..64]);
    put_le16(gdt, 0x1e, gd_crc as u16);

    // 3. Block bitmap (block 2): metadata 0..25 + live block 30 are allocated; 31 & 32 are FREE.
    let bmap = &mut img[BLOCK_BITMAP_BLK as usize * BS..(BLOCK_BITMAP_BLK as usize + 1) * BS];
    for b in 0..25usize {
        set_bit(bmap, b);
    }
    set_bit(bmap, LIVE_DATA_BLK as usize);

    // 4. Inode bitmap (block 3): 1..=11 + 12 (live.txt) allocated; 13, 14, 15 are FREE.
    let imap = &mut img[INODE_BITMAP_BLK as usize * BS..(INODE_BITMAP_BLK as usize + 1) * BS];
    for ino in 1..=12usize {
        set_bit(imap, ino - 1);
    }

    // 5. Data blocks.
    let ld_off = LIVE_DATA_BLK as usize * BS;
    img[ld_off..ld_off + live_data.len()].copy_from_slice(&live_data);
    let sd_off = SECRET_DATA_BLK as usize * BS;
    img[sd_off..sd_off + secret_data.len()].copy_from_slice(&secret_data);
    let od_off = OTHER_DEL_DATA_BLK as usize * BS;
    img[od_off..od_off + other_deleted_data.len()].copy_from_slice(&other_deleted_data);

    // 6. Build pre-deletion inode table block (journal copy) and post-deletion on-disk inode table.
    let mut root_ino = [0u8; INODE_SIZE as usize];
    write_extent_inode(
        &mut root_ino,
        S_IFDIR | 0o755,
        BS as u64,
        2,
        0,
        1,
        0,
        ROOT_DIR_BLK,
        1,
    );

    let mut journal_ino = [0u8; INODE_SIZE as usize];
    write_extent_inode(
        &mut journal_ino,
        S_IFREG | 0o600,
        u64::from(JOURNAL_BLOCKS) * BS as u64,
        1,
        0,
        2,
        0,
        JOURNAL_START_BLK,
        JOURNAL_BLOCKS as u16,
    );

    let mut live_ino = [0u8; INODE_SIZE as usize];
    write_extent_inode(
        &mut live_ino,
        S_IFREG | 0o644,
        live_data.len() as u64,
        1,
        0,
        10,
        0,
        LIVE_DATA_BLK,
        1,
    );

    // Pre-deletion copies of secret/other_del/shared_del (links=1, dtime=0).
    let mut secret_pre = [0u8; INODE_SIZE as usize];
    write_extent_inode(
        &mut secret_pre,
        S_IFREG | 0o644,
        secret_data.len() as u64,
        1,
        0,
        20,
        0,
        SECRET_DATA_BLK,
        1,
    );
    let mut other_pre = [0u8; INODE_SIZE as usize];
    write_extent_inode(
        &mut other_pre,
        S_IFREG | 0o644,
        other_deleted_data.len() as u64,
        1,
        0,
        30,
        0,
        OTHER_DEL_DATA_BLK,
        1,
    );
    let mut shared_pre = [0u8; INODE_SIZE as usize];
    write_extent_inode(
        &mut shared_pre,
        S_IFREG | 0o644,
        live_data.len() as u64,
        1,
        0,
        40,
        0,
        LIVE_DATA_BLK,
        1,
    );

    let mut pre_itable = vec![0u8; BS];
    write_inode_slot(&mut pre_itable, ROOT_INO, &root_ino);
    write_inode_slot(&mut pre_itable, JOURNAL_INO, &journal_ino);
    write_inode_slot(&mut pre_itable, LIVE_INO, &live_ino);
    write_inode_slot(&mut pre_itable, SECRET_INO, &secret_pre);
    write_inode_slot(&mut pre_itable, OTHER_DEL_INO, &other_pre);
    write_inode_slot(&mut pre_itable, SHARED_DEL_INO, &shared_pre);

    // On-disk post-deletion copies (links=0, dtime set).
    let mut secret_del = secret_pre;
    put_le16(&mut secret_del, 0x1a, 0);
    put_le32(&mut secret_del, 0x14, 1_700_000_900);
    let mut other_del = other_pre;
    put_le16(&mut other_del, 0x1a, 0);
    put_le32(&mut other_del, 0x14, 1_700_000_910);
    let mut shared_del = shared_pre;
    put_le16(&mut shared_del, 0x1a, 0);
    put_le32(&mut shared_del, 0x14, 1_700_000_920);

    let mut cur_itable = vec![0u8; BS];
    write_inode_slot(&mut cur_itable, ROOT_INO, &root_ino);
    write_inode_slot(&mut cur_itable, JOURNAL_INO, &journal_ino);
    write_inode_slot(&mut cur_itable, LIVE_INO, &live_ino);
    write_inode_slot(&mut cur_itable, SECRET_INO, &secret_del);
    write_inode_slot(&mut cur_itable, OTHER_DEL_INO, &other_del);
    write_inode_slot(&mut cur_itable, SHARED_DEL_INO, &shared_del);
    img[INODE_TABLE_BLK as usize * BS..(INODE_TABLE_BLK as usize + 1) * BS]
        .copy_from_slice(&cur_itable);

    // 7. Root directory: pre-deletion copy (for journal) has all entries; on-disk has live + slack!
    let pre_dir = build_dir_block(
        seed,
        ROOT_INO,
        1,
        &[
            (ROOT_INO, b".", 2),
            (ROOT_INO, b"..", 2),
            (LIVE_INO, b"live.txt", 1),
            (SECRET_INO, b"secret.txt", 1),
            (OTHER_DEL_INO, b"other_del.txt", 1),
            (SHARED_DEL_INO, b"shared_del.txt", 1),
        ],
        true,
    );
    // Post-deletion on-disk root dir: extend `live.txt`'s rec_len to cover deleted slack records.
    let mut cur_dir = pre_dir.clone();
    let live_off = 12 + 12; // "." (12) + ".." (12)
    let end_limit = BS - 12;
    put_le16(&mut cur_dir, live_off + 4, (end_limit - live_off) as u16);
    let mut dsum = kernel_crc32c(seed, &ROOT_INO.to_le_bytes());
    dsum = kernel_crc32c(dsum, &1u32.to_le_bytes());
    dsum = kernel_crc32c(dsum, &cur_dir[..BS - 4]);
    put_le32(&mut cur_dir, BS - 4, dsum);
    img[ROOT_DIR_BLK as usize * BS..(ROOT_DIR_BLK as usize + 1) * BS].copy_from_slice(&cur_dir);

    // 8. JBD2 journal (blocks 9..25): superblock (jblk 0) + committed tx seq 10 (jblk 1..5).
    let features = if csum_v3 { 16 | 2 } else { 8 };
    let seq = 10u32;
    let mut jsb = vec![0u8; BS];
    put_be32(&mut jsb, 0, J_MAGIC);
    put_be32(&mut jsb, 4, 4); // superblock v2
    put_be32(&mut jsb, 8, 0);
    put_be32(&mut jsb, 12, BS as u32);
    put_be32(&mut jsb, 16, JOURNAL_BLOCKS);
    put_be32(&mut jsb, 20, 1); // first
    put_be32(&mut jsb, 24, seq + 1); // sequence
    put_be32(&mut jsb, 28, 0); // start (0 = clean ring)
    put_be32(&mut jsb, 40, features);
    jsb[48..64].copy_from_slice(&UUID);
    jsb[80] = 4; // s_checksum_type = crc32c
    let jsb_csum = kernel_crc32c(u32::MAX, &jsb[..1024]);
    put_be32(&mut jsb, 252, jsb_csum);

    let mut desc = vec![0u8; BS];
    put_be32(&mut desc, 0, J_MAGIC);
    put_be32(&mut desc, 4, 1); // descriptor
    put_be32(&mut desc, 8, seq);
    let mut pos = 12usize;
    for (idx, (home, copy_bytes)) in [(INODE_TABLE_BLK, &pre_itable), (ROOT_DIR_BLK, &pre_dir)]
        .into_iter()
        .enumerate()
    {
        let flags = if idx == 1 { 2 | 8 } else { 2 }; // SAME_UUID, LAST_TAG on second
        let csum = kernel_crc32c(kernel_crc32c(seed, &seq.to_be_bytes()), copy_bytes);
        if csum_v3 {
            put_be32(&mut desc, pos, home as u32);
            put_be32(&mut desc, pos + 4, flags);
            put_be32(&mut desc, pos + 8, (home >> 32) as u32);
            put_be32(&mut desc, pos + 12, csum);
            pos += 16;
        } else {
            put_be32(&mut desc, pos, home as u32);
            put_be16(&mut desc, pos + 4, csum as u16);
            put_be16(&mut desc, pos + 6, flags as u16);
            pos += 10; // 8-byte tag + 2-byte v2 padding
        }
    }
    let desc_csum = kernel_crc32c(seed, &desc);
    put_be32(&mut desc, BS - 4, desc_csum);

    let mut commit = vec![0u8; BS];
    put_be32(&mut commit, 0, J_MAGIC);
    put_be32(&mut commit, 4, 2); // commit
    put_be32(&mut commit, 8, seq);
    commit[48..56].copy_from_slice(&1_700_000_500u64.to_be_bytes());
    let commit_csum = kernel_crc32c(seed, &commit);
    put_be32(&mut commit, 16, commit_csum);

    let jbase = JOURNAL_START_BLK as usize * BS;
    img[jbase..jbase + BS].copy_from_slice(&jsb);
    img[jbase + BS..jbase + 2 * BS].copy_from_slice(&desc);
    img[jbase + 2 * BS..jbase + 3 * BS].copy_from_slice(&pre_itable);
    img[jbase + 3 * BS..jbase + 4 * BS].copy_from_slice(&pre_dir);
    img[jbase + 4 * BS..jbase + 5 * BS].copy_from_slice(&commit);

    ExtFixture {
        bytes: img,
        live_data,
        secret_data,
        other_deleted_data,
    }
}
