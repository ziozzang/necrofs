//! Synthetic HFS+, HFSX, Journaled HFS+ and APFS disk images built strictly in memory from
//! Apple TN1150, Apple File System Reference, and Apple BSD-3-Clause LZFSE format specifications.
//! No `mkfs`, `hdiutil`, `mount`, `losetup`, `sudo`, or real devices are ever used.
#![allow(dead_code)]

use flate2::{Compression, write::ZlibEncoder};
use std::io::Write;

pub const BS: u32 = 4096;
const MAC_EPOCH_DIFF: u32 = 2_082_844_800;

fn put_be16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}
fn put_le16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_le32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_le64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn hfs_checksum(bytes: &[u8]) -> u32 {
    let mut cksum: u32 = 0;
    for &b in bytes {
        cksum = (cksum << 8) ^ cksum.wrapping_add(u32::from(b));
    }
    !cksum
}

pub fn apfs_fletcher64(block: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    for chunk in block[8..].as_chunks::<4>().0 {
        let word = u64::from(u32::from_le_bytes(*chunk));
        sum1 = (sum1 + word) % 0xFFFF_FFFF;
        sum2 = (sum2 + sum1) % 0xFFFF_FFFF;
    }
    let check1 = 0xFFFF_FFFF - ((sum1 + sum2) % 0xFFFF_FFFF);
    let check2 = 0xFFFF_FFFF - ((sum1 + check1) % 0xFFFF_FFFF);
    (check2 << 32) | check1
}

fn seal_apfs(block: &mut [u8], oid: u64, xid: u64, obj_type: u32) {
    put_le64(block, 0x08, oid);
    put_le64(block, 0x10, xid);
    put_le32(block, 0x18, obj_type);
    put_le32(block, 0x1C, 0);
    let ck = apfs_fletcher64(block);
    put_le64(block, 0x00, ck);
}

fn utf16be(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out
}

// ===========================================================================
// HFS+ / HFSX Builder
// ===========================================================================
fn encode_hfs_fork(b: &mut [u8], at: usize, logical_size: u64, extents: &[(u32, u32)]) {
    let total_blocks: u32 = extents
        .iter()
        .map(|&(_, c)| c)
        .sum::<u32>()
        .max(logical_size.div_ceil(u64::from(BS)) as u32);
    put_be64(b, at, logical_size);
    put_be32(b, at + 8, BS);
    put_be32(b, at + 12, total_blocks);
    for (i, &(s, c)) in extents.iter().take(8).enumerate() {
        put_be32(b, at + 16 + i * 8, s);
        put_be32(b, at + 20 + i * 8, c);
    }
}

fn hfs_btree_node(
    kind: i8,
    height: u8,
    flink: u32,
    records: &[Vec<u8>],
    node_size: usize,
) -> Vec<u8> {
    let mut buf = vec![0u8; node_size];
    put_be32(&mut buf, 0, flink);
    put_be32(&mut buf, 4, 0);
    buf[8] = kind as u8;
    buf[9] = height;
    put_be16(&mut buf, 10, records.len() as u16);
    let mut off = 14usize;
    for (i, rec) in records.iter().enumerate() {
        put_be16(&mut buf, node_size - 2 * (i + 1), off as u16);
        buf[off..off + rec.len()].copy_from_slice(rec);
        off += rec.len();
    }
    put_be16(&mut buf, node_size - 2 * (records.len() + 1), off as u16);
    buf
}

fn hfs_btree_header_rec(
    tree_depth: u16,
    root_node: u32,
    leaf_records: u32,
    first_leaf: u32,
    node_size: u16,
    total_nodes: u32,
    compare_type: u8,
) -> Vec<u8> {
    let mut r = vec![0u8; 106];
    put_be16(&mut r, 0x00, tree_depth);
    put_be32(&mut r, 0x02, root_node);
    put_be32(&mut r, 0x06, leaf_records);
    put_be32(&mut r, 0x0A, first_leaf);
    put_be32(&mut r, 0x0E, first_leaf);
    put_be16(&mut r, 0x12, node_size);
    put_be16(&mut r, 0x14, 516);
    put_be32(&mut r, 0x16, total_nodes);
    r[0x25] = compare_type;
    put_be32(&mut r, 0x26, 2); // kBTBigKeysMask
    r
}

fn hfs_catalog_key(parent_id: u32, name: &str) -> Vec<u8> {
    let name_b = utf16be(name);
    let units = (name_b.len() / 2) as u16;
    let key_len = 4 + 2 + name_b.len() as u16;
    let mut k = Vec::with_capacity(2 + key_len as usize);
    k.extend_from_slice(&key_len.to_be_bytes());
    k.extend_from_slice(&parent_id.to_be_bytes());
    k.extend_from_slice(&units.to_be_bytes());
    k.extend_from_slice(&name_b);
    k
}

fn hfs_folder_rec(parent_id: u32, name: &str, folder_id: u32) -> Vec<u8> {
    let mut rec = hfs_catalog_key(parent_id, name);
    let mut d = vec![0u8; 88];
    put_be16(&mut d, 0x00, 0x0001);
    put_be32(&mut d, 0x08, folder_id);
    put_be32(&mut d, 0x0C, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be32(&mut d, 0x10, MAC_EPOCH_DIFF + 1_700_000_100);
    rec.extend_from_slice(&d);
    rec
}

#[allow(clippy::too_many_arguments)]
fn hfs_file_rec(
    parent_id: u32,
    name: &str,
    file_id: u32,
    uid: u32,
    data_size: u64,
    data_exts: &[(u32, u32)],
    rsrc_size: u64,
    rsrc_exts: &[(u32, u32)],
    hard_link_inode: Option<u32>,
) -> Vec<u8> {
    let mut rec = hfs_catalog_key(parent_id, name);
    let mut d = vec![0u8; 248];
    put_be16(&mut d, 0x00, 0x0002);
    put_be32(&mut d, 0x08, file_id);
    put_be32(&mut d, 0x0C, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be32(&mut d, 0x10, MAC_EPOCH_DIFF + 1_700_000_200);
    put_be32(&mut d, 0x20, uid);
    put_be32(&mut d, 0x24, 100);
    put_be16(&mut d, 0x2A, 0o100644);
    if let Some(ino_num) = hard_link_inode {
        put_be32(&mut d, 0x2C, ino_num);
        d[0x30..0x34].copy_from_slice(b"hlnk");
        d[0x34..0x38].copy_from_slice(b"hfs+");
    }
    encode_hfs_fork(&mut d, 0x58, data_size, data_exts);
    encode_hfs_fork(&mut d, 0xA8, rsrc_size, rsrc_exts);
    rec.extend_from_slice(&d);
    rec
}

fn hfs_extent_rec(
    file_id: u32,
    fork_type: u8,
    start_block: u32,
    overflow: &[(u32, u32)],
) -> Vec<u8> {
    let mut r = vec![0u8; 12 + 64];
    put_be16(&mut r, 0, 10);
    r[2] = fork_type;
    r[3] = 0;
    put_be32(&mut r, 4, file_id);
    put_be32(&mut r, 8, start_block);
    for (i, &(s, c)) in overflow.iter().take(8).enumerate() {
        put_be32(&mut r, 12 + i * 8, s);
        put_be32(&mut r, 16 + i * 8, c);
    }
    r
}

fn set_hfs_bit(bitmap: &mut [u8], block: u32) {
    let idx = (block / 8) as usize;
    let bit = 7 - (block % 8);
    bitmap[idx] |= 1u8 << bit;
}

/// What `build_hfs_image` produces: raw disk bytes and exact expected payload slices.
pub struct HfsFixture {
    pub bytes: Vec<u8>,
    pub live_data: Vec<u8>,
    pub frag_data: Vec<u8>,
    pub deleted_journal_data: Vec<u8>,
    pub deleted_rsrc_data: Vec<u8>,
    pub reused_deleted_data: Vec<u8>,
    pub trimmed_data_len: usize,
    pub hard_link_data: Vec<u8>,
    pub hangul_deleted_data: Vec<u8>,
}

/// Build a synthetic Journaled HFS+ (or HFSX when `case_sensitive`) image featuring:
/// - Live files (`live.txt`, `Case.txt` & `case.txt` on HFSX, fragmented 10-extent file via
///   Extents Overflow B-tree, hard link resolving through `\0\0\0\0HFS+ Private Data/iNode42`,
///   and a file with a resource fork).
/// - Journaled pre-deletion catalog leaf node containing:
///   - `deleted.txt` (all blocks free & intact -> `VERIFIED`, `EXACT_EXTENT`)
///   - `deleted.txt.rsrc` (resource fork -> `VERIFIED`, `RESOURCE_FORK`)
///   - `reused.bin` (first block reused by `live.txt` -> `PARTIAL`, `REUSED_BY_LIVE_FILE`)
///   - `trimmed.bin` (all blocks free and zeroed -> `TRIMMED_SUSPECT`)
/// - Optional wrapped/corrupted journal (`wrap_journal = true`).
/// - Optional damaged primary Volume Header forcing fallback to Alternate Volume Header (`damage_primary = true`).
pub fn build_hfs_image(
    case_sensitive: bool,
    journaled: bool,
    wrap_journal: bool,
    damage_primary: bool,
) -> HfsFixture {
    let total_blocks: u32 = 128;
    let bs = BS as usize;
    let mut img = vec![0u8; total_blocks as usize * bs];

    // Block map:
    // 0: primary VH at +1024
    // 1: allocation bitmap
    // 2..4: extents overflow B-tree (node 0 header, node 1 leaf)
    // 4..6: catalog B-tree (node 0 header, node 1 leaf)
    // 6: JournalInfoBlock
    // 7..15: journal (8 blocks = 32 KiB; block 7 has journal_header at offset 0, ring starts at 7*4096 + 512)
    // 16: live.txt (1 block, also collides with reused.bin!)
    // 17..27: frag.bin (10 non-contiguous/split 1-block extents -> 8 inline + 2 overflow!)
    // 28: private iNode42 data (hard link target)
    // 29: deleted.txt data (free, intact)
    // 30: deleted.txt resource fork (free, intact)
    // 31: reused.bin block 1 (free; block 0 was block 16 owned by live.txt)
    // 32: trimmed.bin (free, all zeros)
    // 127: alternate VH at volume_len - 1024

    let live_data: Vec<u8> = b"Live HFS+ file payload occupying block 16.\n".repeat(40);
    img[16 * bs..16 * bs + live_data.len()].copy_from_slice(&live_data);

    let mut frag_data = Vec::new();
    let frag_blocks: [u32; 10] = [17, 19, 21, 23, 25, 18, 20, 22, 24, 26];
    for (i, &blk) in frag_blocks.iter().enumerate() {
        let mut chunk = vec![0u8; bs];
        let tag = format!("FRAG-EXTENT-{i:02}-");
        for (j, b) in chunk.iter_mut().enumerate() {
            *b = tag.as_bytes()[j % tag.len()];
        }
        img[blk as usize * bs..(blk as usize + 1) * bs].copy_from_slice(&chunk);
        frag_data.extend_from_slice(&chunk);
    }

    let hard_link_data = b"Target bytes behind HFS+ hard link iNode42!\n".repeat(12);
    img[28 * bs..28 * bs + hard_link_data.len()].copy_from_slice(&hard_link_data);

    let deleted_journal_data =
        b"Deleted from HFS+ journal! Recovered intact via TN1150 block list.\n".repeat(20);
    img[29 * bs..29 * bs + deleted_journal_data.len()].copy_from_slice(&deleted_journal_data);

    let deleted_rsrc_data = b"RESOURCE-FORK-METADATA-BYTES".repeat(15);
    img[30 * bs..30 * bs + deleted_rsrc_data.len()].copy_from_slice(&deleted_rsrc_data);

    let mut reused_deleted_data = vec![0u8; bs * 2];
    reused_deleted_data[..bs].fill(b'A');
    reused_deleted_data[bs..].fill(b'B');
    // Block 16 is overwritten by live_data; block 31 still holds 'B's.
    img[31 * bs..32 * bs].copy_from_slice(&reused_deleted_data[bs..]);

    let trimmed_data_len = bs;
    // Block 32 left as all zeros.
    let hangul_live_data = b"Korean NFD live file in HFS+ catalog.\n".to_vec();
    img[33 * bs..33 * bs + hangul_live_data.len()].copy_from_slice(&hangul_live_data);
    let hangul_deleted_data = b"Korean NFD deleted file recovered from HFS+ journal.\n".to_vec();
    img[34 * bs..34 * bs + hangul_deleted_data.len()].copy_from_slice(&hangul_deleted_data);

    // Allocation bitmap (block 1): mark metadata + live files + hard link target as allocated.
    let mut bitmap = vec![0u8; bs];
    for blk in [
        0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 28, 33, 127,
    ] {
        set_hfs_bit(&mut bitmap, blk);
    }
    for &blk in &frag_blocks {
        set_hfs_bit(&mut bitmap, blk);
    }
    img[bs..2 * bs].copy_from_slice(&bitmap);

    // Extents Overflow B-tree (blocks 2, 3).
    let ext_hdr = hfs_btree_node(
        1,
        0,
        0,
        &[hfs_btree_header_rec(1, 1, 1, 1, BS as u16, 2, 0xBC)],
        bs,
    );
    let ext_leaf = hfs_btree_node(
        -1,
        1,
        0,
        &[hfs_extent_rec(22, 0x00, 8, &[(24, 1), (26, 1)])],
        bs,
    );
    img[2 * bs..3 * bs].copy_from_slice(&ext_hdr);
    img[3 * bs..4 * bs].copy_from_slice(&ext_leaf);

    // Live Catalog B-tree (blocks 4, 5).
    let cmp_type = if case_sensitive { 0xBC } else { 0xCF };
    let cat_hdr = hfs_btree_node(
        1,
        0,
        0,
        &[hfs_btree_header_rec(1, 1, 8, 1, BS as u16, 2, cmp_type)],
        bs,
    );
    let mut live_recs = vec![
        hfs_folder_rec(1, "MacVol", 2),
        hfs_folder_rec(2, "docs", 16),
        hfs_folder_rec(2, "\0\0\0\0HFS+ Private Data", 17),
        hfs_file_rec(
            16,
            "live.txt",
            20,
            501,
            live_data.len() as u64,
            &[(16, 1)],
            0,
            &[],
            None,
        ),
        hfs_file_rec(
            16,
            "frag.bin",
            22,
            501,
            frag_data.len() as u64,
            &frag_blocks[..8].iter().map(|&b| (b, 1)).collect::<Vec<_>>(),
            0,
            &[],
            None,
        ),
        hfs_file_rec(
            16,
            "\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}.txt",
            33,
            501,
            hangul_live_data.len() as u64,
            &[(33, 1)],
            0,
            &[],
            None,
        ),
        hfs_file_rec(
            17,
            "iNode42",
            23,
            0,
            hard_link_data.len() as u64,
            &[(28, 1)],
            0,
            &[],
            None,
        ),
        hfs_file_rec(16, "link.txt", 24, 501, 0, &[], 0, &[], Some(42)),
    ];
    if case_sensitive {
        live_recs.push(hfs_file_rec(
            16,
            "Case.txt",
            25,
            501,
            live_data.len() as u64,
            &[(16, 1)],
            0,
            &[],
            None,
        ));
        live_recs.push(hfs_file_rec(
            16,
            "case.txt",
            26,
            501,
            hard_link_data.len() as u64,
            &[(28, 1)],
            0,
            &[],
            None,
        ));
    }
    let cat_leaf = hfs_btree_node(-1, 1, 0, &live_recs, bs);
    img[4 * bs..5 * bs].copy_from_slice(&cat_hdr);
    img[5 * bs..6 * bs].copy_from_slice(&cat_leaf);

    // Journal (block 6 = JIB, blocks 7..15 = 32 KiB journal buffer).
    if journaled {
        let j_off = 7u64 * bs as u64;
        let j_size = 8u64 * bs as u64;
        let mut jib = vec![0u8; 180];
        put_be32(&mut jib, 0x00, 0x01); // kJIJournalInFSMask
        put_be64(&mut jib, 0x24, j_off);
        put_be64(&mut jib, 0x2C, j_size);
        img[6 * bs..6 * bs + 180].copy_from_slice(&jib);

        let jstart = j_off as usize;
        let mut jhdr = vec![0u8; 48];
        put_be32(&mut jhdr, 0x00, 0x4A4E_4C78); // "JNLx"
        put_be32(&mut jhdr, 0x04, 0x1234_5678); // endian BE
        put_be64(&mut jhdr, 0x08, 512); // start == end (cleanly checkpointed!)
        put_be64(&mut jhdr, 0x10, 512);
        put_be64(&mut jhdr, 0x18, j_size);
        put_be32(&mut jhdr, 0x20, 512); // blhdr_size
        put_be32(&mut jhdr, 0x28, 512); // jhdr_size
        put_be32(&mut jhdr, 0x2C, 7); // sequence_num
        let jcsum = hfs_checksum(&jhdr);
        put_be32(&mut jhdr, 0x24, jcsum);
        img[jstart..jstart + 48].copy_from_slice(&jhdr);

        if wrap_journal {
            // Overwrite ring area with non-zero bytes so scanner reports JOURNAL_WRAPPED.
            img[jstart + 512..jstart + 512 + 1024].fill(0xCC);
        } else {
            // Pre-deletion catalog leaf node containing deleted.txt (+ rsrc), reused.bin, trimmed.bin.
            let mut old_recs = live_recs.clone();
            old_recs.push(hfs_file_rec(
                16,
                "deleted.txt",
                30,
                501,
                deleted_journal_data.len() as u64,
                &[(29, 1)],
                deleted_rsrc_data.len() as u64,
                &[(30, 1)],
                None,
            ));
            old_recs.push(hfs_file_rec(
                16,
                "reused.bin",
                31,
                501,
                reused_deleted_data.len() as u64,
                &[(16, 1), (31, 1)],
                0,
                &[],
                None,
            ));
            old_recs.push(hfs_file_rec(
                16,
                "trimmed.bin",
                32,
                501,
                trimmed_data_len as u64,
                &[(32, 1)],
                0,
                &[],
                None,
            ));
            old_recs.push(hfs_file_rec(
                16,
                "\u{1107}\u{1169}\u{1100}\u{1169}\u{1109}\u{1165}.txt",
                34,
                501,
                hangul_deleted_data.len() as u64,
                &[(34, 1)],
                0,
                &[],
                None,
            ));
            let old_leaf = hfs_btree_node(-1, 1, 0, &old_recs, bs);

            let bl_pos = jstart + 512;
            let bytes_used = 512u32 + bs as u32;
            let mut blhdr = vec![0u8; 512];
            put_be16(&mut blhdr, 0x00, 30); // max_blocks
            put_be16(&mut blhdr, 0x02, 2); // num_blocks (binfo[0] control + binfo[1] leaf copy)
            put_be32(&mut blhdr, 0x04, bytes_used);
            // binfo[1]: catalog leaf block 5 -> sector 5 * (4096 / 512) = 40
            put_be64(&mut blhdr, 0x10 + 16, 5 * 8);
            put_be32(&mut blhdr, 0x10 + 16 + 8, bs as u32);
            let bl_csum = hfs_checksum(&blhdr);
            put_be32(&mut blhdr, 0x08, bl_csum);
            img[bl_pos..bl_pos + 512].copy_from_slice(&blhdr);
            img[bl_pos + 512..bl_pos + 512 + bs].copy_from_slice(&old_leaf);
        }
    }

    // Volume Header (512 bytes) written to primary (+1024) and alternate (end - 1024).
    let mut vh = vec![0u8; 512];
    if case_sensitive {
        put_be16(&mut vh, 0x00, 0x4858); // "HX"
        put_be16(&mut vh, 0x02, 5);
    } else {
        put_be16(&mut vh, 0x00, 0x482B); // "H+"
        put_be16(&mut vh, 0x02, 4);
    }
    let attrs = (1u32 << 8) | if journaled { 1u32 << 13 } else { 0 };
    put_be32(&mut vh, 0x04, attrs);
    put_be32(&mut vh, 0x0C, if journaled { 6 } else { 0 });
    put_be32(&mut vh, 0x10, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be32(&mut vh, 0x14, MAC_EPOCH_DIFF + 1_700_000_500);
    put_be32(&mut vh, 0x20, live_recs.len() as u32);
    put_be32(&mut vh, 0x24, 3);
    put_be32(&mut vh, 0x28, BS);
    put_be32(&mut vh, 0x2C, total_blocks);
    put_be32(&mut vh, 0x30, total_blocks - 30);
    put_be32(&mut vh, 0x40, 100);
    encode_hfs_fork(&mut vh, 0x70, bs as u64, &[(1, 1)]);
    encode_hfs_fork(&mut vh, 0xC0, (2 * bs) as u64, &[(2, 2)]);
    encode_hfs_fork(&mut vh, 0x110, (2 * bs) as u64, &[(4, 2)]);

    let len = img.len();
    if !damage_primary {
        img[1024..1024 + 512].copy_from_slice(&vh);
    } else {
        img[1024..1024 + 512].fill(0xEE);
    }
    img[len - 1024..len - 1024 + 512].copy_from_slice(&vh);

    HfsFixture {
        bytes: img,
        live_data,
        frag_data,
        deleted_journal_data,
        deleted_rsrc_data,
        reused_deleted_data,
        trimmed_data_len,
        hard_link_data,
        hangul_deleted_data,
    }
}

// ===========================================================================
// APFS Helpers & Synthetic Container Builder
// ===========================================================================
fn apfs_key_hdr(obj_id: u64, rec_type: u8) -> u64 {
    obj_id | (u64::from(rec_type) << 60)
}

#[allow(clippy::too_many_arguments)]
fn apfs_inode_kv(
    id: u64,
    parent_id: u64,
    private_id: u64,
    mode: u16,
    mod_time_ns: u64,
    bsd_flags: u32,
    internal_flags: u64,
    uncompressed_size: u64,
    dstream_size: Option<u64>,
    inline_name: Option<&str>,
) -> (Vec<u8>, Vec<u8>) {
    let mut k = vec![0u8; 8];
    put_le64(&mut k, 0, apfs_key_hdr(id, 3));
    let mut v = vec![0u8; 92];
    put_le64(&mut v, 0x00, parent_id);
    put_le64(&mut v, 0x08, private_id);
    put_le64(&mut v, 0x10, mod_time_ns);
    put_le64(&mut v, 0x18, mod_time_ns);
    put_le64(&mut v, 0x20, mod_time_ns);
    put_le64(&mut v, 0x28, mod_time_ns);
    put_le64(&mut v, 0x30, internal_flags);
    put_le32(&mut v, 0x44, bsd_flags);
    put_le32(&mut v, 0x48, 501);
    put_le32(&mut v, 0x4C, 20);
    put_le16(&mut v, 0x50, mode);
    put_le64(&mut v, 0x54, uncompressed_size);

    let mut xfs: Vec<(u8, Vec<u8>)> = Vec::new();
    if let Some(dsz) = dstream_size {
        let mut ds = vec![0u8; 40];
        put_le64(&mut ds, 0, dsz);
        put_le64(&mut ds, 8, dsz);
        xfs.push((8, ds));
    }
    if let Some(nm) = inline_name {
        let mut nb = nm.as_bytes().to_vec();
        nb.push(0);
        xfs.push((4, nb));
    }
    if !xfs.is_empty() {
        let mut data = Vec::new();
        let mut hdrs = Vec::new();
        for (xtype, xval) in &xfs {
            hdrs.push(*xtype);
            hdrs.push(0);
            hdrs.extend_from_slice(&(xval.len() as u16).to_le_bytes());
            data.extend_from_slice(xval);
            while data.len() % 8 != 0 {
                data.push(0);
            }
        }
        v.extend_from_slice(&(xfs.len() as u16).to_le_bytes());
        v.extend_from_slice(&(data.len() as u16).to_le_bytes());
        v.extend_from_slice(&hdrs);
        v.extend_from_slice(&data);
    }
    (k, v)
}

fn apfs_drec_kv(parent_id: u64, name: &str, file_id: u64, dtype: u16) -> (Vec<u8>, Vec<u8>) {
    let mut nb = name.as_bytes().to_vec();
    nb.push(0);
    let len_and_hash = nb.len() as u32;
    let mut k = Vec::with_capacity(12 + nb.len());
    k.extend_from_slice(&apfs_key_hdr(parent_id, 9).to_le_bytes());
    k.extend_from_slice(&len_and_hash.to_le_bytes());
    k.extend_from_slice(&nb);
    let mut v = vec![0u8; 18];
    put_le64(&mut v, 0, file_id);
    put_le64(&mut v, 8, 1_700_000_000_000_000_000);
    put_le16(&mut v, 16, dtype);
    (k, v)
}

fn apfs_extent_kv(owner_id: u64, logical: u64, length: u64, phys_block: u64) -> (Vec<u8>, Vec<u8>) {
    let mut k = vec![0u8; 16];
    put_le64(&mut k, 0, apfs_key_hdr(owner_id, 8));
    put_le64(&mut k, 8, logical);
    let mut v = vec![0u8; 24];
    put_le64(&mut v, 0, length);
    put_le64(&mut v, 8, phys_block);
    (k, v)
}

fn apfs_xattr_embedded_kv(inode_id: u64, name: &str, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut nb = name.as_bytes().to_vec();
    nb.push(0);
    let mut k = Vec::with_capacity(10 + nb.len());
    k.extend_from_slice(&apfs_key_hdr(inode_id, 4).to_le_bytes());
    k.extend_from_slice(&(nb.len() as u16).to_le_bytes());
    k.extend_from_slice(&nb);
    let mut v = vec![0u8; 4 + payload.len()];
    put_le16(&mut v, 0, 2); // XATTR_DATA_EMBEDDED
    put_le16(&mut v, 2, payload.len() as u16);
    v[4..].copy_from_slice(payload);
    (k, v)
}

fn apfs_xattr_stream_kv(
    inode_id: u64,
    name: &str,
    dstream_id: u64,
    size: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut nb = name.as_bytes().to_vec();
    nb.push(0);
    let mut k = Vec::with_capacity(10 + nb.len());
    k.extend_from_slice(&apfs_key_hdr(inode_id, 4).to_le_bytes());
    k.extend_from_slice(&(nb.len() as u16).to_le_bytes());
    k.extend_from_slice(&nb);
    let mut v = vec![0u8; 4 + 16];
    put_le16(&mut v, 0, 1); // XATTR_DATA_STREAM
    put_le16(&mut v, 2, 16);
    put_le64(&mut v, 4, dstream_id);
    put_le64(&mut v, 12, size);
    (k, v)
}

fn apfs_snap_meta_kv(snap_xid: u64, sblock_oid: u64, name: &str) -> (Vec<u8>, Vec<u8>) {
    let mut k = vec![0u8; 8];
    put_le64(&mut k, 0, apfs_key_hdr(snap_xid, 1));
    let mut nb = name.as_bytes().to_vec();
    nb.push(0);
    let mut v = vec![0u8; 0x32 + nb.len()];
    put_le64(&mut v, 0x08, sblock_oid);
    put_le64(&mut v, 0x10, 1_700_000_000_000_000_000);
    put_le16(&mut v, 0x30, nb.len() as u16);
    v[0x32..].copy_from_slice(&nb);
    (k, v)
}

fn make_apfs_btree_node(
    oid: u64,
    xid: u64,
    obj_type: u32,
    is_root: bool,
    fixed_kv: Option<(u32, u32)>,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let bs = BS as usize;
    let mut block = vec![0u8; bs];
    let flags = 0x0002u16 // BTNODE_LEAF
        | if is_root { 0x0001 } else { 0 }
        | if fixed_kv.is_some() { 0x0004 } else { 0 };
    let val_base = if is_root { bs - 40 } else { bs };
    let entry_w = if fixed_kv.is_some() { 4usize } else { 8usize };
    let toc_len = entries.len() * entry_w;
    let key_base = 56 + toc_len;

    put_le16(&mut block, 0x20, flags);
    put_le16(&mut block, 0x22, 0);
    put_le32(&mut block, 0x24, entries.len() as u32);
    put_le16(&mut block, 0x28, 0);
    put_le16(&mut block, 0x2A, toc_len as u16);

    let mut k_cur = 0usize;
    let mut v_cur = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        let t = 56 + i * entry_w;
        block[key_base + k_cur..key_base + k_cur + k.len()].copy_from_slice(k);
        v_cur += v.len();
        block[val_base - v_cur..val_base - v_cur + v.len()].copy_from_slice(v);
        if fixed_kv.is_some() {
            put_le16(&mut block, t, k_cur as u16);
            put_le16(&mut block, t + 2, v_cur as u16);
        } else {
            put_le16(&mut block, t, k_cur as u16);
            put_le16(&mut block, t + 2, k.len() as u16);
            put_le16(&mut block, t + 4, v_cur as u16);
            put_le16(&mut block, t + 6, v.len() as u16);
        }
        k_cur += k.len();
    }
    if let Some((fk, fv)) = fixed_kv {
        if is_root {
            put_le32(&mut block, val_base + 0x04, BS);
            put_le32(&mut block, val_base + 0x08, fk);
            put_le32(&mut block, val_base + 0x0C, fv);
            put_le64(&mut block, val_base + 0x18, entries.len() as u64);
            put_le64(&mut block, val_base + 0x20, 1);
        }
    } else if is_root {
        put_le32(&mut block, val_base + 0x04, BS);
        put_le64(&mut block, val_base + 0x18, entries.len() as u64);
        put_le64(&mut block, val_base + 0x20, 1);
    }
    seal_apfs(&mut block, oid, xid, obj_type);
    block
}

fn make_omap(
    omap_paddr: u64,
    tree_paddr: u64,
    xid: u64,
    mappings: &[(u64, u64, u64)],
) -> (Vec<u8>, Vec<u8>) {
    let mut kvs = Vec::new();
    for &(oid, exid, paddr) in mappings {
        let mut k = vec![0u8; 16];
        put_le64(&mut k, 0, oid);
        put_le64(&mut k, 8, exid);
        let mut v = vec![0u8; 16];
        put_le32(&mut v, 4, BS);
        put_le64(&mut v, 8, paddr);
        kvs.push((k, v));
    }
    let tree = make_apfs_btree_node(tree_paddr, xid, 0x02, true, Some((16, 16)), &kvs);
    let mut omap = vec![0u8; BS as usize];
    put_le64(&mut omap, 0x30, tree_paddr);
    seal_apfs(&mut omap, omap_paddr, xid, 0x0B);
    (omap, tree)
}

#[allow(clippy::too_many_arguments)]
fn make_apsb(
    oid: u64,
    xid: u64,
    vol_name: &str,
    uuid_seed: u8,
    encrypted: bool,
    omap_oid: u64,
    root_tree_oid: u64,
    snap_meta_tree_oid: u64,
    num_snaps: u64,
) -> Vec<u8> {
    let mut b = vec![0u8; BS as usize];
    put_le32(&mut b, 0x20, 0x4253_5041); // "APSB"
    put_le32(&mut b, 0x24, 0);
    if encrypted {
        put_le32(&mut b, 0x64, 0x01); // crypto_cpflags non-zero
    }
    put_le64(&mut b, 0x80, omap_oid);
    put_le64(&mut b, 0x88, root_tree_oid);
    put_le64(&mut b, 0x98, snap_meta_tree_oid);
    put_le64(&mut b, 0xE0, num_snaps);
    b[0xF0..0x100].fill(uuid_seed);
    put_le64(&mut b, 0x100, 1_700_000_000_000_000_000);
    put_le64(
        &mut b,
        0x108,
        if encrypted { 0x08 } else { 0x01 }, // APFS_FS_ONEKEY vs APFS_FS_UNENCRYPTED
    );
    let nb = vol_name.as_bytes();
    b[0x2C0..0x2C0 + nb.len()].copy_from_slice(nb);
    seal_apfs(&mut b, oid, xid, 0x0D);
    b
}

#[allow(clippy::too_many_arguments)]
fn make_nxsb(
    _paddr: u64,
    xid: u64,
    block_count: u64,
    xp_desc_base: u64,
    xp_desc_blocks: u32,
    omap_oid: u64,
    fs_oid: u64,
) -> Vec<u8> {
    let mut b = vec![0u8; BS as usize];
    put_le32(&mut b, 0x20, 0x4253_584E); // "NXSB"
    put_le32(&mut b, 0x24, BS);
    put_le64(&mut b, 0x28, block_count);
    b[0x48..0x58].fill(0x42);
    put_le64(&mut b, 0x58, 1000);
    put_le64(&mut b, 0x60, xid + 1);
    put_le32(&mut b, 0x68, xp_desc_blocks);
    put_le64(&mut b, 0x70, xp_desc_base);
    put_le64(&mut b, 0xA0, omap_oid);
    put_le32(&mut b, 0xB4, 100);
    put_le64(&mut b, 0xB8, fs_oid);
    seal_apfs(&mut b, 1, xid, 0x01);
    b
}

fn decmpfs_xattr(ctype: u32, uncompressed_len: u64, payload: &[u8]) -> Vec<u8> {
    let mut x = vec![0u8; 16 + payload.len()];
    put_le32(&mut x, 0, 0x636D_7066); // "fpmc"
    put_le32(&mut x, 4, ctype);
    put_le64(&mut x, 8, uncompressed_len);
    x[16..].copy_from_slice(payload);
    x
}

fn encode_zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Encode a minimal valid LZVN stream using literal + match (sml_l / lrg_l + sml_d / eos).
pub fn encode_lzvn_simple(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let take = (data.len() - pos).min(255);
        if take <= 15 {
            out.push(0xE0 | take as u8);
        } else {
            out.push(0xE0);
            out.push((take - 16) as u8);
        }
        out.extend_from_slice(&data[pos..pos + take]);
        pos += take;
    }
    out.push(0x06); // EOS
    out
}

/// Encode an LZFSE `bvxn` stream wrapping LZVN payload.
pub fn encode_lzfse_bvxn(data: &[u8]) -> Vec<u8> {
    let lzvn = encode_lzvn_simple(data);
    let mut out = Vec::new();
    out.extend_from_slice(b"bvxn");
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
    out.extend_from_slice(&lzvn);
    out.extend_from_slice(b"bvx$");
    out
}

/// Build a type 4 zlib resource fork with one or more 64 KiB chunks.
pub fn build_zlib_rsrc(data: &[u8]) -> Vec<u8> {
    let mut chunks = Vec::new();
    for part in data.chunks(65_536) {
        chunks.push(encode_zlib(part));
    }
    let table_hdr_len = 4 + chunks.len() * 8;
    let mut table = vec![0u8; table_hdr_len];
    put_le32(&mut table, 0, chunks.len() as u32);
    let mut cur = table_hdr_len;
    let mut body = Vec::new();
    for (i, ch) in chunks.iter().enumerate() {
        put_le32(&mut table, 4 + i * 8, cur as u32);
        put_le32(&mut table, 8 + i * 8, ch.len() as u32);
        body.extend_from_slice(ch);
        cur += ch.len();
    }
    let data_off = 0x100usize;
    let data_len = 4 + table.len() + body.len();
    let mut rsrc = vec![0u8; data_off + data_len];
    put_be32(&mut rsrc, 0, data_off as u32);
    put_be32(&mut rsrc, 4, (data_off + data_len) as u32);
    put_be32(&mut rsrc, 8, data_len as u32);
    put_be32(&mut rsrc, 12, 0);
    put_be32(&mut rsrc, data_off, (table.len() + body.len()) as u32);
    rsrc[data_off + 4..data_off + 4 + table.len()].copy_from_slice(&table);
    rsrc[data_off + 4 + table.len()..].copy_from_slice(&body);
    rsrc
}

/// Build a type 8 (LZVN) or type 12 (LZFSE) resource fork with LE u32 offset table.
pub fn build_table_rsrc(chunks: &[Vec<u8>]) -> Vec<u8> {
    let table_bytes = (chunks.len() + 1) * 4;
    let mut rsrc = vec![0u8; table_bytes];
    let mut off = table_bytes;
    for (i, ch) in chunks.iter().enumerate() {
        put_le32(&mut rsrc, i * 4, off as u32);
        rsrc.extend_from_slice(ch);
        off += ch.len();
    }
    put_le32(&mut rsrc, chunks.len() * 4, off as u32);
    rsrc
}

pub struct ApfsFixture {
    pub bytes: Vec<u8>,
    pub live_data: Vec<u8>,
    pub snap_deleted_data: Vec<u8>,
    pub cp_deleted_data: Vec<u8>,
    pub cp_reused_data: Vec<u8>,
    pub orphan_data: Vec<u8>,
    pub clone_data: Vec<u8>,
    pub zlib_inline_data: Vec<u8>,
    pub zlib_rsrc_data: Vec<u8>,
    pub lzvn_inline_data: Vec<u8>,
    pub lzvn_rsrc_data: Vec<u8>,
    pub lzfse_inline_data: Vec<u8>,
    pub lzfse_rsrc_data: Vec<u8>,
    pub hangul_snap_data: Vec<u8>,
}

/// Build a rich synthetic APFS container exercising:
/// - Snapshot-backed deleted file (`SNAP_FILE` -> `SNAPSHOT`, `VERIFIED`)
/// - Prior-checkpoint deleted file (`CP_FILE` -> `CHECKPOINT`, `VERIFIED`)
/// - Prior-checkpoint deleted file whose block was reused by `live.txt` (`CP_REUSED` -> `PARTIAL`)
/// - Orphan unallocated FS-tree leaf node (`ORPHAN_FILE` -> `MAPPED_ORPHAN`, `UNVERIFIED`)
/// - Zero-filled checkpoint file (`ZERO_FILE` -> `TRIMMED_SUSPECT`)
/// - Clone sharing live extent (`CLONE_FILE`)
/// - All 6 `com.apple.decmpfs` modes (zlib 3/4, LZVN 7/8, LZFSE 11/12)!
pub fn build_apfs_image(encrypted: bool) -> ApfsFixture {
    let total_blocks: u64 = 96;
    let bs = BS as usize;
    let mut img = vec![0u8; total_blocks as usize * bs];

    let live_data = b"Live APFS file occupying block 40.\n".repeat(30);
    let snap_deleted_data = b"Preserved inside an immutable APFS snapshot!\n".repeat(25);
    let cp_deleted_data = b"Recovered from an earlier APFS NXSB checkpoint!\n".repeat(22);
    let mut cp_reused_data = vec![0u8; bs * 2];
    cp_reused_data[..bs].fill(b'X');
    cp_reused_data[bs..].fill(b'Y');
    let orphan_data = b"Leftover unallocated APFS FS-tree leaf node data.\n".repeat(15);
    let clone_data = b"Shared extent bytes for APFS clone file.\n".repeat(20);
    let zlib_inline_data = b"Inline decmpfs zlib type 3 test payload! ".repeat(10);
    let zlib_rsrc_data = b"Resource-fork decmpfs zlib type 4 test payload! ".repeat(40);
    let lzvn_inline_data = b"Inline decmpfs LZVN type 7 test payload! ".repeat(6);
    let lzvn_rsrc_data = b"Resource-fork decmpfs LZVN type 8 test payload! ".repeat(20);
    let lzfse_inline_data = b"Inline decmpfs LZFSE type 11 test payload! ".repeat(6);
    let lzfse_rsrc_data = b"Resource-fork decmpfs LZFSE type 12 test payload! ".repeat(20);

    // Block assignments:
    // 0: latest NXSB (xid 20)
    // 1: prior NXSB checkpoint (xid 10) in xp_desc ring (base=1, blocks=4)
    // 5: latest container omap, 6: latest container omap tree
    // 7: latest APSB (vol OID 100), 8: latest vol omap, 9: latest vol omap tree, 10: latest fs-tree (OID 200)
    // 11: snap_meta_tree (physical), 12: snap APSB, 13: snap omap, 14: snap omap tree, 15: snap fs-tree (OID 201)
    // 16: prior cp container omap, 17: prior cp container omap tree
    // 18: prior cp APSB (OID 100), 19: prior cp vol omap, 20: prior cp vol omap tree, 21: prior cp fs-tree (OID 202)
    // 30: orphan leftover FS-tree leaf node (unreferenced by any checkpoint/omap!)
    // Data blocks:
    // 40: live.txt (also overwrites block 0 of cp_reused.bin!)
    // 41: snap_deleted.txt
    // 42: cp_deleted.txt
    // 43: cp_reused.bin block 1 (free)
    // 44: zero_file.bin (all zeros)
    // 45: orphan.txt
    // 46: clone.bin (shared with live_clone.bin!)
    // 47: rsrc stream for zlib type 4
    // 48: rsrc stream for lzvn type 8
    // 49: rsrc stream for lzfse type 12

    img[40 * bs..40 * bs + live_data.len()].copy_from_slice(&live_data);
    img[41 * bs..41 * bs + snap_deleted_data.len()].copy_from_slice(&snap_deleted_data);
    img[42 * bs..42 * bs + cp_deleted_data.len()].copy_from_slice(&cp_deleted_data);
    img[43 * bs..44 * bs].copy_from_slice(&cp_reused_data[bs..]);
    img[45 * bs..45 * bs + orphan_data.len()].copy_from_slice(&orphan_data);
    img[46 * bs..46 * bs + clone_data.len()].copy_from_slice(&clone_data);

    let zlib_rsrc = build_zlib_rsrc(&zlib_rsrc_data);
    img[47 * bs..47 * bs + zlib_rsrc.len()].copy_from_slice(&zlib_rsrc);
    let lzvn_rsrc = build_table_rsrc(&[encode_lzvn_simple(&lzvn_rsrc_data)]);
    img[48 * bs..48 * bs + lzvn_rsrc.len()].copy_from_slice(&lzvn_rsrc);
    let lzfse_rsrc = build_table_rsrc(&[encode_lzfse_bvxn(&lzfse_rsrc_data)]);
    img[49 * bs..49 * bs + lzfse_rsrc.len()].copy_from_slice(&lzfse_rsrc);
    let hangul_apfs_live = b"Korean NFD live file on APFS.\n".to_vec();
    img[50 * bs..50 * bs + hangul_apfs_live.len()].copy_from_slice(&hangul_apfs_live);
    let hangul_snap_data = b"Korean NFD deleted file preserved in APFS snapshot.\n".to_vec();
    img[51 * bs..51 * bs + hangul_snap_data.len()].copy_from_slice(&hangul_snap_data);

    // Build latest container metadata (xid 20).
    let nxsb_latest = make_nxsb(0, 20, total_blocks, 1, 4, 5, 100);
    img[0..bs].copy_from_slice(&nxsb_latest);
    let (co_map, co_tree) = make_omap(5, 6, 20, &[(100, 20, 7)]);
    img[5 * bs..6 * bs].copy_from_slice(&co_map);
    img[6 * bs..7 * bs].copy_from_slice(&co_tree);

    let apsb_latest = make_apsb(100, 20, "MacData", 0xAA, encrypted, 8, 200, 11, 1);
    img[7 * bs..8 * bs].copy_from_slice(&apsb_latest);
    let (vo_map, vo_tree) = make_omap(8, 9, 20, &[(200, 20, 10)]);
    img[8 * bs..9 * bs].copy_from_slice(&vo_map);
    img[9 * bs..10 * bs].copy_from_slice(&vo_tree);

    // Live fs-tree: live.txt (ino 10) + live_clone.bin (ino 11 sharing block 46)
    let live_entries = vec![
        apfs_inode_kv(
            2,
            1,
            2,
            0o040755,
            1_700_000_000_000_000_000,
            0,
            0,
            0,
            None,
            None,
        ),
        apfs_drec_kv(2, "live.txt", 10, 8),
        apfs_inode_kv(
            10,
            2,
            10,
            0o100644,
            1_700_000_020_000_000_000,
            0,
            0,
            live_data.len() as u64,
            Some(live_data.len() as u64),
            None,
        ),
        apfs_extent_kv(10, 0, live_data.len() as u64, 40),
        apfs_drec_kv(2, "live_clone.bin", 11, 8),
        apfs_inode_kv(
            11,
            2,
            11,
            0o100644,
            1_700_000_020_000_000_000,
            0,
            0,
            clone_data.len() as u64,
            Some(clone_data.len() as u64),
            None,
        ),
        apfs_extent_kv(11, 0, clone_data.len() as u64, 46),
        apfs_drec_kv(
            2,
            "\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}.txt",
            12,
            8,
        ),
        apfs_inode_kv(
            12,
            2,
            12,
            0o100644,
            1_700_000_020_000_000_000,
            0,
            0,
            hangul_apfs_live.len() as u64,
            Some(hangul_apfs_live.len() as u64),
            None,
        ),
        apfs_extent_kv(12, 0, hangul_apfs_live.len() as u64, 50),
    ];
    let live_fst = make_apfs_btree_node(200, 20, 0x0E, true, None, &live_entries);
    img[10 * bs..11 * bs].copy_from_slice(&live_fst);

    // Tier 1: Snapshot metadata tree + snapshot APSB + omap + fs-tree (xid 15).
    let snap_meta = make_apfs_btree_node(
        11,
        15,
        0x10,
        true,
        None,
        &[apfs_snap_meta_kv(
            15,
            12,
            "com.apple.TimeMachine.2026-12-27",
        )],
    );
    img[11 * bs..12 * bs].copy_from_slice(&snap_meta);
    let snap_apsb = make_apsb(100, 15, "MacData", 0xAA, encrypted, 13, 201, 0, 0);
    img[12 * bs..13 * bs].copy_from_slice(&snap_apsb);
    let (so_map, so_tree) = make_omap(13, 14, 15, &[(201, 15, 15)]);
    img[13 * bs..14 * bs].copy_from_slice(&so_map);
    img[14 * bs..15 * bs].copy_from_slice(&so_tree);

    let snap_entries = vec![
        apfs_inode_kv(
            2,
            1,
            2,
            0o040755,
            1_700_000_000_000_000_000,
            0,
            0,
            0,
            None,
            None,
        ),
        // Regular deleted file preserved in snapshot.
        apfs_drec_kv(2, "snap_deleted.txt", 20, 8),
        apfs_inode_kv(
            20,
            2,
            20,
            0o100644,
            1_700_000_015_000_000_000,
            0,
            0,
            snap_deleted_data.len() as u64,
            Some(snap_deleted_data.len() as u64),
            None,
        ),
        apfs_extent_kv(20, 0, snap_deleted_data.len() as u64, 41),
        apfs_drec_kv(2, "\u{1109}\u{1161}\u{110C}\u{1175}\u{11AB}.txt", 28, 8),
        apfs_inode_kv(
            28,
            2,
            28,
            0o100644,
            1_700_000_015_000_000_000,
            0,
            0,
            hangul_snap_data.len() as u64,
            Some(hangul_snap_data.len() as u64),
            None,
        ),
        apfs_extent_kv(28, 0, hangul_snap_data.len() as u64, 51),
        // Clone sharing block 46 with live_clone.bin.
        apfs_drec_kv(2, "clone.bin", 21, 8),
        apfs_inode_kv(
            21,
            2,
            21,
            0o100644,
            1_700_000_015_000_000_000,
            0,
            0,
            clone_data.len() as u64,
            Some(clone_data.len() as u64),
            None,
        ),
        apfs_extent_kv(21, 0, clone_data.len() as u64, 46),
        // decmpfs type 3: inline zlib
        apfs_drec_kv(2, "zlib_inline.txt", 22, 8),
        apfs_inode_kv(
            22,
            2,
            22,
            0o100644,
            1_700_000_015_000_000_000,
            0x20,
            0x01,
            zlib_inline_data.len() as u64,
            None,
            None,
        ),
        apfs_xattr_embedded_kv(
            22,
            "com.apple.decmpfs",
            &decmpfs_xattr(
                3,
                zlib_inline_data.len() as u64,
                &encode_zlib(&zlib_inline_data),
            ),
        ),
        // decmpfs type 4: resource-fork zlib (stream xattr at dstream 104)
        apfs_drec_kv(2, "zlib_rsrc.txt", 23, 8),
        apfs_inode_kv(
            23,
            2,
            23,
            0o100644,
            1_700_000_015_000_000_000,
            0x20,
            0x01,
            zlib_rsrc_data.len() as u64,
            None,
            None,
        ),
        apfs_xattr_embedded_kv(
            23,
            "com.apple.decmpfs",
            &decmpfs_xattr(4, zlib_rsrc_data.len() as u64, &[]),
        ),
        apfs_xattr_stream_kv(23, "com.apple.ResourceFork", 104, zlib_rsrc.len() as u64),
        apfs_extent_kv(104, 0, zlib_rsrc.len() as u64, 47),
        // decmpfs type 7: inline LZVN
        apfs_drec_kv(2, "lzvn_inline.txt", 24, 8),
        apfs_inode_kv(
            24,
            2,
            24,
            0o100644,
            1_700_000_015_000_000_000,
            0x20,
            0x01,
            lzvn_inline_data.len() as u64,
            None,
            None,
        ),
        apfs_xattr_embedded_kv(
            24,
            "com.apple.decmpfs",
            &decmpfs_xattr(
                7,
                lzvn_inline_data.len() as u64,
                &encode_lzvn_simple(&lzvn_inline_data),
            ),
        ),
        // decmpfs type 8: resource-fork LZVN
        apfs_drec_kv(2, "lzvn_rsrc.txt", 25, 8),
        apfs_inode_kv(
            25,
            2,
            25,
            0o100644,
            1_700_000_015_000_000_000,
            0x20,
            0x01,
            lzvn_rsrc_data.len() as u64,
            None,
            None,
        ),
        apfs_xattr_embedded_kv(
            25,
            "com.apple.decmpfs",
            &decmpfs_xattr(8, lzvn_rsrc_data.len() as u64, &[]),
        ),
        apfs_xattr_stream_kv(25, "com.apple.ResourceFork", 108, lzvn_rsrc.len() as u64),
        apfs_extent_kv(108, 0, lzvn_rsrc.len() as u64, 48),
        // decmpfs type 11: inline LZFSE (`bvxn`)
        apfs_drec_kv(2, "lzfse_inline.txt", 26, 8),
        apfs_inode_kv(
            26,
            2,
            26,
            0o100644,
            1_700_000_015_000_000_000,
            0x20,
            0x01,
            lzfse_inline_data.len() as u64,
            None,
            None,
        ),
        apfs_xattr_embedded_kv(
            26,
            "com.apple.decmpfs",
            &decmpfs_xattr(
                11,
                lzfse_inline_data.len() as u64,
                &encode_lzfse_bvxn(&lzfse_inline_data),
            ),
        ),
        // decmpfs type 12: resource-fork LZFSE
        apfs_drec_kv(2, "lzfse_rsrc.txt", 27, 8),
        apfs_inode_kv(
            27,
            2,
            27,
            0o100644,
            1_700_000_015_000_000_000,
            0x20,
            0x01,
            lzfse_rsrc_data.len() as u64,
            None,
            None,
        ),
        apfs_xattr_embedded_kv(
            27,
            "com.apple.decmpfs",
            &decmpfs_xattr(12, lzfse_rsrc_data.len() as u64, &[]),
        ),
        apfs_xattr_stream_kv(27, "com.apple.ResourceFork", 112, lzfse_rsrc.len() as u64),
        apfs_extent_kv(112, 0, lzfse_rsrc.len() as u64, 49),
    ];
    let snap_fst = make_apfs_btree_node(201, 15, 0x0E, true, None, &snap_entries);
    img[15 * bs..16 * bs].copy_from_slice(&snap_fst);

    // Tier 2: Prior checkpoint NXSB (xid 10) at block 1 inside xp_desc ring.
    let nxsb_cp = make_nxsb(1, 10, total_blocks, 1, 4, 16, 100);
    img[bs..2 * bs].copy_from_slice(&nxsb_cp);
    let (pco_map, pco_tree) = make_omap(16, 17, 10, &[(100, 10, 18)]);
    img[16 * bs..17 * bs].copy_from_slice(&pco_map);
    img[17 * bs..18 * bs].copy_from_slice(&pco_tree);
    let cp_apsb = make_apsb(100, 10, "MacData", 0xAA, encrypted, 19, 202, 0, 0);
    img[18 * bs..19 * bs].copy_from_slice(&cp_apsb);
    let (pvo_map, pvo_tree) = make_omap(19, 20, 10, &[(202, 10, 21)]);
    img[19 * bs..20 * bs].copy_from_slice(&pvo_map);
    img[20 * bs..21 * bs].copy_from_slice(&pvo_tree);
    let cp_entries = vec![
        apfs_inode_kv(
            2,
            1,
            2,
            0o040755,
            1_700_000_000_000_000_000,
            0,
            0,
            0,
            None,
            None,
        ),
        apfs_drec_kv(2, "cp_deleted.txt", 30, 8),
        apfs_inode_kv(
            30,
            2,
            30,
            0o100644,
            1_700_000_010_000_000_000,
            0,
            0,
            cp_deleted_data.len() as u64,
            Some(cp_deleted_data.len() as u64),
            None,
        ),
        apfs_extent_kv(30, 0, cp_deleted_data.len() as u64, 42),
        apfs_drec_kv(2, "cp_reused.bin", 31, 8),
        apfs_inode_kv(
            31,
            2,
            31,
            0o100644,
            1_700_000_010_000_000_000,
            0,
            0,
            cp_reused_data.len() as u64,
            Some(cp_reused_data.len() as u64),
            None,
        ),
        apfs_extent_kv(31, 0, BS as u64, 40), // overwritten by live.txt!
        apfs_extent_kv(31, BS as u64, BS as u64, 43),
        apfs_drec_kv(2, "zero_file.bin", 32, 8),
        apfs_inode_kv(
            32,
            2,
            32,
            0o100644,
            1_700_000_010_000_000_000,
            0,
            0,
            BS as u64,
            Some(BS as u64),
            None,
        ),
        apfs_extent_kv(32, 0, BS as u64, 44), // all zeros!
    ];
    let cp_fst = make_apfs_btree_node(202, 10, 0x0E, true, None, &cp_entries);
    img[21 * bs..22 * bs].copy_from_slice(&cp_fst);

    // Tier 3: Orphan leftover FS-tree leaf node at unallocated block 30 (xid 5).
    let orphan_entries = vec![
        apfs_inode_kv(
            40,
            2,
            40,
            0o100644,
            1_700_000_005_000_000_000,
            0,
            0,
            orphan_data.len() as u64,
            Some(orphan_data.len() as u64),
            Some("orphan.txt"),
        ),
        apfs_extent_kv(40, 0, orphan_data.len() as u64, 45),
    ];
    let orphan_node = make_apfs_btree_node(203, 5, 0x03, false, None, &orphan_entries);
    img[30 * bs..31 * bs].copy_from_slice(&orphan_node);

    ApfsFixture {
        bytes: img,
        live_data,
        snap_deleted_data,
        cp_deleted_data,
        cp_reused_data,
        orphan_data,
        clone_data,
        zlib_inline_data,
        zlib_rsrc_data,
        lzvn_inline_data,
        lzvn_rsrc_data,
        lzfse_inline_data,
        lzfse_rsrc_data,
        hangul_snap_data,
    }
}

/// Build a small unencrypted APFS container carrying `com.apple.quarantine` xattrs on both a live
/// file (`/downloaded.dmg`) and a snapshot-deleted file (`/removed.pkg`).
pub fn build_apfs_quarantine(live_quarantine: &[u8], deleted_quarantine: &[u8]) -> Vec<u8> {
    let bs = BS as usize;
    let total_blocks = 32u64;
    let mut img = vec![0u8; total_blocks as usize * bs];

    let live_data = b"live-dmg-bytes";
    let del_data = b"deleted-pkg-bytes";
    img[24 * bs..24 * bs + live_data.len()].copy_from_slice(live_data);
    img[25 * bs..25 * bs + del_data.len()].copy_from_slice(del_data);

    // Latest NXSB (xid 20) at block 0 and checkpoint slot block 2.
    let nxsb_live = make_nxsb(0, 20, total_blocks, 1, 4, 4, 100);
    img[0..bs].copy_from_slice(&nxsb_live);
    let nxsb_live_cp = make_nxsb(2, 20, total_blocks, 1, 4, 4, 100);
    img[2 * bs..3 * bs].copy_from_slice(&nxsb_live_cp);

    let (co_map, co_tree) = make_omap(4, 5, 20, &[(100, 20, 6)]);
    img[4 * bs..5 * bs].copy_from_slice(&co_map);
    img[5 * bs..6 * bs].copy_from_slice(&co_tree);
    let apsb = make_apsb(100, 20, "MacData", 0xAA, false, 7, 200, 11, 1);
    img[6 * bs..7 * bs].copy_from_slice(&apsb);
    let (vo_map, vo_tree) = make_omap(7, 8, 20, &[(200, 20, 10)]);
    img[7 * bs..8 * bs].copy_from_slice(&vo_map);
    img[8 * bs..9 * bs].copy_from_slice(&vo_tree);

    let live_entries = vec![
        apfs_inode_kv(
            2,
            1,
            2,
            0o040755,
            1_700_000_000_000_000_000,
            0,
            0,
            0,
            None,
            None,
        ),
        apfs_drec_kv(2, "downloaded.dmg", 10, 8),
        apfs_inode_kv(
            10,
            2,
            10,
            0o100644,
            1_700_000_020_000_000_000,
            0,
            0,
            live_data.len() as u64,
            Some(live_data.len() as u64),
            None,
        ),
        apfs_extent_kv(10, 0, live_data.len() as u64, 24),
        apfs_xattr_embedded_kv(10, "com.apple.quarantine", live_quarantine),
    ];
    let live_fst = make_apfs_btree_node(200, 20, 0x0E, true, None, &live_entries);
    img[10 * bs..11 * bs].copy_from_slice(&live_fst);

    let snap_meta = make_apfs_btree_node(
        11,
        15,
        0x10,
        true,
        None,
        &[apfs_snap_meta_kv(
            15,
            12,
            "com.apple.TimeMachine.quarantine",
        )],
    );
    img[11 * bs..12 * bs].copy_from_slice(&snap_meta);
    let snap_apsb = make_apsb(100, 15, "MacData", 0xAA, false, 13, 201, 0, 0);
    img[12 * bs..13 * bs].copy_from_slice(&snap_apsb);
    let (so_map, so_tree) = make_omap(13, 14, 15, &[(201, 15, 15)]);
    img[13 * bs..14 * bs].copy_from_slice(&so_map);
    img[14 * bs..15 * bs].copy_from_slice(&so_tree);

    let snap_entries = vec![
        apfs_inode_kv(
            2,
            1,
            2,
            0o040755,
            1_700_000_000_000_000_000,
            0,
            0,
            0,
            None,
            None,
        ),
        apfs_drec_kv(2, "removed.pkg", 20, 8),
        apfs_inode_kv(
            20,
            2,
            20,
            0o100644,
            1_700_000_015_000_000_000,
            0,
            0,
            del_data.len() as u64,
            Some(del_data.len() as u64),
            None,
        ),
        apfs_extent_kv(20, 0, del_data.len() as u64, 25),
        apfs_xattr_embedded_kv(20, "com.apple.quarantine", deleted_quarantine),
    ];
    let snap_fst = make_apfs_btree_node(201, 15, 0x0E, true, None, &snap_entries);
    img[15 * bs..16 * bs].copy_from_slice(&snap_fst);

    img
}
