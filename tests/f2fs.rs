//! End-to-end tests of the real `necrofs` binary on synthetic F2FS disk images.
//!
//! No `mkfs.f2fs`, `fsck.f2fs`, `mount`, `losetup`, `sudo`, or real block devices are used.
//! Every image is constructed in memory from the public F2FS on-disk specification and checked
//! unchanged by SHA-256 before and after every read-only command.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const BLK: usize = 4096;
const BPS: u32 = 512; // blocks per segment (log_blocks_per_seg = 9)
const F2FS_MAGIC: u32 = 0xF2F5_2010;
const COMPRESS_ADDR: u32 = 0xFFFF_FFFE;

// Feature flags
const FEAT_ENCRYPT: u32 = 0x0001;
const FEAT_EXTRA_ATTR: u32 = 0x0008;
const FEAT_INODE_CRTIME: u32 = 0x0100;
const FEAT_SB_CHKSUM: u32 = 0x0800;
const FEAT_COMPRESSION: u32 = 0x2000;

// Checkpoint flags
const CP_UMOUNT_FLAG: u32 = 0x0001;

// Inode inline flags
const F2FS_INLINE_DATA: u8 = 0x02;
const F2FS_INLINE_DENTRY: u8 = 0x04;
const F2FS_DATA_EXIST: u8 = 0x08;
const F2FS_EXTRA_ATTR: u8 = 0x20;

// Inode flags
const F2FS_COMPR_FL: u32 = 0x0000_0004;
const F2FS_ENCRYPT_FL: u32 = 0x0000_0800;

// Segment layout:
// seg 0..2:   ckpt (blk 512..1536) — wait: segment0_blkaddr = 512 (2 MiB aligned, after SB0/SB1 in blk 0/1)
// seg 2..4:   sit  (blk 1536..2560, 2 segments = set 0 + set 1)
// seg 4..6:   nat  (blk 2560..3584, 2 segments = set 0 + set 1)
// seg 6..8:   ssa  (blk 3584..4608, 2 segments)
// seg 8..12:  main (blk 4608..6656, 4 segments = 2048 blocks)
const SEG0_BLK: u32 = 512;
const CP_BLK: u32 = SEG0_BLK;
const SIT_BLK: u32 = CP_BLK + 2 * BPS;
const NAT_BLK: u32 = SIT_BLK + 2 * BPS;
const SSA_BLK: u32 = NAT_BLK + 2 * BPS;
const MAIN_BLK: u32 = SSA_BLK + 2 * BPS;
const TOTAL_MAIN_SEGS: u32 = 4;
const TOTAL_BLKS: u64 = (MAIN_BLK + TOTAL_MAIN_SEGS * BPS) as u64;

const ROOT_INO: u32 = 3;
const NODE_INO: u32 = 1;
const META_INO: u32 = 2;

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("f2fs-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn file_sha256(path: &Path) -> String {
    sha256(&fs::read(path).unwrap())
}

fn f2fs_crc32(data: &[u8]) -> u32 {
    let mut crc = F2FS_MAGIC;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn set_bit_le(bitmap: &mut [u8], bit: usize) {
    bitmap[bit >> 3] |= 1u8 << (bit & 7);
}
fn set_bit_msb(bitmap: &mut [u8], bit: usize) {
    bitmap[bit >> 3] |= 0x80u8 >> (bit & 7);
}

/// Simple raw LZ4 block encoder (literals-only for short or valid match encoding for test payloads).
fn lz4_encode_literals(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() + 16);
    let tok = (src.len().min(15) as u8) << 4;
    out.push(tok);
    if src.len() >= 15 {
        let mut rem = src.len() - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(src);
    out
}

/// Simple raw LZ4 block encoder using repeated-byte runs when present so compressed size < raw size.
fn lz4_encode_simple(src: &[u8]) -> Vec<u8> {
    // Find a repeated 4-byte run and encode a single match if compressible, else literals.
    if src.len() < 32 {
        return lz4_encode_literals(src);
    }
    let seed = &src[0..4];
    let mut mlen = 4usize;
    while mlen < src.len() - 8 && src[mlen] == src[mlen % 4] {
        mlen += 1;
    }
    if mlen >= 32 {
        // Emit 4 literal bytes, then match of (mlen - 4) at offset 4, then trailing literals.
        let mut out = Vec::new();
        let match_len = mlen - 4;
        let m_ext = match_len - 4;
        let tok = (4u8 << 4) | (m_ext.min(15) as u8);
        out.push(tok);
        out.extend_from_slice(seed);
        out.extend_from_slice(&4u16.to_le_bytes());
        if m_ext >= 15 {
            let mut rem = m_ext - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(&lz4_encode_literals(&src[mlen..]));
        return out;
    }
    lz4_encode_literals(src)
}

struct F2fsBuilder {
    img: Vec<u8>,
    sit_maps: [[u8; 64]; TOTAL_MAIN_SEGS as usize],
    sit_counts: [u16; TOTAL_MAIN_SEGS as usize],
    ssa_type: [u8; TOTAL_MAIN_SEGS as usize],
    ssa_entries: Vec<Vec<(u32, u8, u16)>>, // [seg][blkoff] = (nid, ver, ofs_in_node)
}

impl F2fsBuilder {
    fn new(label: &str, features: u32) -> Self {
        let mut b = Self {
            img: vec![0u8; TOTAL_BLKS as usize * BLK],
            sit_maps: [[0u8; 64]; TOTAL_MAIN_SEGS as usize],
            sit_counts: [0u16; TOTAL_MAIN_SEGS as usize],
            ssa_type: [0u8; TOTAL_MAIN_SEGS as usize],
            ssa_entries: vec![vec![(0, 0, 0); BPS as usize]; TOTAL_MAIN_SEGS as usize],
        };
        let sb = b.build_sb(label, features);
        b.img[1024..1024 + 3072].copy_from_slice(&sb);
        b.img[5120..5120 + 3072].copy_from_slice(&sb);
        b
    }

    fn build_sb(&self, label: &str, features: u32) -> Vec<u8> {
        let mut sb = vec![0u8; 3072];
        put_u32(&mut sb, 0x00, F2FS_MAGIC);
        put_u16(&mut sb, 0x04, 1); // major_ver
        put_u16(&mut sb, 0x06, 15); // minor_ver
        put_u32(&mut sb, 0x08, 9); // log_sectorsize (512)
        put_u32(&mut sb, 0x0C, 3); // log_sectors_per_block (8)
        put_u32(&mut sb, 0x10, 12); // log_blocksize (4096)
        put_u32(&mut sb, 0x14, 9); // log_blocks_per_seg (512)
        put_u32(&mut sb, 0x18, 1); // segs_per_sec
        put_u32(&mut sb, 0x1C, 1); // secs_per_zone
        put_u32(&mut sb, 0x20, 0xBFC); // checksum_offset
        put_u64(&mut sb, 0x24, TOTAL_BLKS);
        put_u32(&mut sb, 0x2C, 2 + 2 + 2 + 2 + TOTAL_MAIN_SEGS);
        put_u32(&mut sb, 0x30, 2 + 2 + 2 + 2 + TOTAL_MAIN_SEGS);
        put_u32(&mut sb, 0x34, 2); // ckpt
        put_u32(&mut sb, 0x38, 2); // sit
        put_u32(&mut sb, 0x3C, 2); // nat
        put_u32(&mut sb, 0x40, 2); // ssa
        put_u32(&mut sb, 0x44, TOTAL_MAIN_SEGS);
        put_u32(&mut sb, 0x48, SEG0_BLK);
        put_u32(&mut sb, 0x4C, CP_BLK);
        put_u32(&mut sb, 0x50, SIT_BLK);
        put_u32(&mut sb, 0x54, NAT_BLK);
        put_u32(&mut sb, 0x58, SSA_BLK);
        put_u32(&mut sb, 0x5C, MAIN_BLK);
        put_u32(&mut sb, 0x60, ROOT_INO);
        put_u32(&mut sb, 0x64, NODE_INO);
        put_u32(&mut sb, 0x68, META_INO);
        // Fixed UUID
        let uuid: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01,
        ];
        sb[0x6C..0x7C].copy_from_slice(&uuid);
        // UTF-16LE label
        for (i, unit) in label.encode_utf16().enumerate() {
            put_u16(&mut sb, 0x7C + i * 2, unit);
        }
        put_u32(&mut sb, 0x884, features);
        if (features & FEAT_SB_CHKSUM) != 0 {
            let crc = f2fs_crc32(&sb[..0xBFC]);
            put_u32(&mut sb, 0xBFC, crc);
        }
        sb
    }

    fn blk_mut(&mut self, blkaddr: u32) -> &mut [u8] {
        let off = blkaddr as usize * BLK;
        &mut self.img[off..off + BLK]
    }

    fn set_ssa(&mut self, blkaddr: u32, is_node: bool, nid: u32, ofs_in_node: u16) {
        let rel = blkaddr - MAIN_BLK;
        let seg = (rel / BPS) as usize;
        let off = (rel % BPS) as usize;
        self.ssa_type[seg] = u8::from(is_node);
        self.ssa_entries[seg][off] = (nid, 0, ofs_in_node);
    }

    /// Force a block into a specific Main segment (so node/data blocks can have distinct SSA types).
    fn alloc_in_seg(&mut self, seg: u32, blkoff: u32, mark_sit: bool) -> u32 {
        let blk = MAIN_BLK + seg * BPS + blkoff;
        if mark_sit {
            set_bit_msb(&mut self.sit_maps[seg as usize], blkoff as usize);
            self.sit_counts[seg as usize] += 1;
        }
        blk
    }

    fn write_ssa(&mut self) {
        for seg in 0..TOTAL_MAIN_SEGS as usize {
            let mut blk = vec![0u8; BLK];
            for (i, &(nid, ver, ofs)) in self.ssa_entries[seg].iter().enumerate() {
                let base = i * 7;
                put_u32(&mut blk, base, nid);
                blk[base + 4] = ver;
                put_u16(&mut blk, base + 5, ofs);
            }
            blk[4091] = self.ssa_type[seg];
            self.blk_mut(SSA_BLK + seg as u32).copy_from_slice(&blk);
        }
    }

    fn write_nat_entry(&mut self, set: u32, nid: u32, ino: u32, blkaddr: u32) {
        let nat_blk_idx = nid / 455;
        let idx = (nid % 455) as usize;
        let addr = NAT_BLK + set * BPS + nat_blk_idx;
        let base = idx * 9;
        let blk = self.blk_mut(addr);
        blk[base] = 0; // version
        put_u32(blk, base + 1, ino);
        put_u32(blk, base + 5, blkaddr);
    }

    fn write_sit_table(&mut self, set: u32) {
        let addr = SIT_BLK + set * BPS;
        let mut blk = vec![0u8; BLK];
        for seg in 0..TOTAL_MAIN_SEGS as usize {
            let base = seg * 74;
            put_u16(&mut blk, base, self.sit_counts[seg]);
            blk[base + 2..base + 66].copy_from_slice(&self.sit_maps[seg]);
            put_u64(&mut blk, base + 66, 1_700_000_000);
        }
        self.blk_mut(addr).copy_from_slice(&blk);
    }

    fn write_cp_pack(
        &mut self,
        pack: u32, // 1 or 2
        ver: u64,
        flags: u32,
        sit_set: u8,
        nat_set: u8,
        nat_journal: &[(u32, u32, u32)], // (nid, ino, blkaddr)
    ) {
        let start = CP_BLK + (pack - 1) * BPS;
        let total_blks = if nat_journal.is_empty() { 2u32 } else { 3u32 };
        let mut hdr = vec![0u8; BLK];
        put_u64(&mut hdr, 0x00, ver);
        put_u64(&mut hdr, 0x08, (TOTAL_MAIN_SEGS * BPS) as u64);
        put_u64(&mut hdr, 0x10, 100);
        put_u32(&mut hdr, 0x84, flags);
        put_u32(&mut hdr, 0x88, total_blks);
        put_u32(&mut hdr, 0x8C, 1); // cp_pack_start_sum
        put_u32(&mut hdr, 0x90, 10);
        put_u32(&mut hdr, 0x94, 10);
        put_u32(&mut hdr, 0x98, 100);
        put_u32(&mut hdr, 0x9C, 1); // sit_ver_bitmap_bytesize
        put_u32(&mut hdr, 0xA0, 1); // nat_ver_bitmap_bytesize
        put_u32(&mut hdr, 0xA4, 4092); // checksum_offset
        put_u64(&mut hdr, 0xA8, ver * 10);
        if sit_set != 0 {
            set_bit_le(&mut hdr[0xC0..0xC1], 0);
        }
        if nat_set != 0 {
            set_bit_le(&mut hdr[0xC1..0xC2], 0);
        }
        let crc = f2fs_crc32(&hdr[..4092]);
        put_u32(&mut hdr, 4092, crc);
        self.blk_mut(start).copy_from_slice(&hdr);

        if !nat_journal.is_empty() {
            let mut sum = vec![0u8; BLK];
            put_u16(&mut sum, 3584, nat_journal.len() as u16);
            for (i, &(nid, ino, blk)) in nat_journal.iter().enumerate() {
                let off = 3586 + i * 13;
                put_u32(&mut sum, off, nid);
                sum[off + 4] = 0;
                put_u32(&mut sum, off + 5, ino);
                put_u32(&mut sum, off + 9, blk);
            }
            self.blk_mut(start + 1).copy_from_slice(&sum);
        }

        // Trailing backup CP block
        self.blk_mut(start + total_blks - 1).copy_from_slice(&hdr);
    }

    #[allow(clippy::too_many_arguments)]
    fn make_inode_block(
        nid: u32,
        mode: u16,
        inline_flags: u8,
        size: u64,
        flags: u32,
        pino: u32,
        name: &str,
        cp_ver: u64,
        crtime: Option<u64>,
        compress: Option<(u8, u8, u16)>, // (algo, log_cluster_size, compress_flag)
        addrs: &[u32],
        inline_bytes: Option<&[u8]>,
        nids: [u32; 5],
    ) -> [u8; BLK] {
        let mut blk = [0u8; BLK];
        put_u16(&mut blk, 0x00, mode);
        blk[0x03] = inline_flags;
        put_u32(&mut blk, 0x04, 1000); // uid
        put_u32(&mut blk, 0x08, 1000); // gid
        put_u32(&mut blk, 0x0C, 1); // links
        put_u64(&mut blk, 0x10, size);
        put_u64(&mut blk, 0x18, size.div_ceil(BLK as u64).max(1));
        put_u64(&mut blk, 0x20, 1_700_000_100); // atime
        put_u64(&mut blk, 0x28, 1_700_000_200); // ctime
        put_u64(&mut blk, 0x30, 1_700_000_300); // mtime
        put_u32(&mut blk, 0x44, 7); // generation
        put_u32(&mut blk, 0x50, flags);
        put_u32(&mut blk, 0x54, pino);
        let nb = name.as_bytes();
        put_u32(&mut blk, 0x58, nb.len() as u32);
        blk[0x5C..0x5C + nb.len()].copy_from_slice(nb);

        let extra_isize = if (inline_flags & F2FS_EXTRA_ATTR) != 0 {
            let sz = 36usize;
            put_u16(&mut blk, 0x168, sz as u16);
            if let Some(cr) = crtime {
                put_u64(&mut blk, 0x168 + 0x0C, cr);
            }
            if let Some((algo, log_cs, cflag)) = compress {
                blk[0x168 + 0x20] = algo;
                blk[0x168 + 0x21] = log_cs;
                put_u16(&mut blk, 0x168 + 0x22, cflag);
            }
            sz
        } else {
            0
        };

        let addr_base = 0x168 + extra_isize;
        if let Some(data) = inline_bytes {
            let start = addr_base + 4; // skip 1 reserved slot
            blk[start..start + data.len()].copy_from_slice(data);
        } else {
            for (i, &a) in addrs.iter().enumerate() {
                put_u32(&mut blk, addr_base + i * 4, a);
            }
        }
        for (i, &n) in nids.iter().enumerate() {
            put_u32(&mut blk, 4052 + i * 4, n);
        }
        // Node footer
        put_u32(&mut blk, 4072, nid);
        put_u32(&mut blk, 4076, nid); // ino == nid
        put_u32(&mut blk, 4080, 0);
        put_u64(&mut blk, 4084, cp_ver);
        put_u32(&mut blk, 4092, 0);
        blk
    }

    fn make_ptr_node(nid: u32, ino: u32, ptrs: &[u32], cp_ver: u64) -> [u8; BLK] {
        let mut blk = [0u8; BLK];
        for (i, &p) in ptrs.iter().enumerate() {
            put_u32(&mut blk, i * 4, p);
        }
        put_u32(&mut blk, 4072, nid);
        put_u32(&mut blk, 4076, ino);
        put_u64(&mut blk, 4084, cp_ver);
        blk
    }

    fn make_dentry_block(entries: &[(u32, &str, u8)]) -> [u8; BLK] {
        let mut blk = [0u8; BLK];
        let mut slot = 0usize;
        for &(ino, name, ft) in entries {
            let nb = name.as_bytes();
            let slots = nb.len().div_ceil(8);
            set_bit_le(&mut blk[0..27], slot);
            let d_off = 30 + slot * 11;
            put_u32(&mut blk, d_off + 4, ino);
            put_u16(&mut blk, d_off + 8, nb.len() as u16);
            blk[d_off + 10] = ft;
            let f_off = 2384 + slot * 8;
            blk[f_off..f_off + nb.len()].copy_from_slice(nb);
            slot += slots;
        }
        blk
    }

    fn make_inline_dentry(payload_len: usize, entries: &[(u32, &str, u8)]) -> Vec<u8> {
        let nr = (payload_len * 8) / 153;
        let tail = nr * (11 + 8);
        let array_off = payload_len - tail;
        let names_off = array_off + nr * 11;
        let mut buf = vec![0u8; payload_len];
        let mut slot = 0usize;
        for &(ino, name, ft) in entries {
            let nb = name.as_bytes();
            let slots = nb.len().div_ceil(8);
            set_bit_le(&mut buf, slot);
            let d_off = array_off + slot * 11;
            put_u32(&mut buf, d_off + 4, ino);
            put_u16(&mut buf, d_off + 8, nb.len() as u16);
            buf[d_off + 10] = ft;
            let f_off = names_off + slot * 8;
            buf[f_off..f_off + nb.len()].copy_from_slice(nb);
            slot += slots;
        }
        buf
    }

    fn make_compressed_cluster(algo: u8, uncompressed: &[u8], with_csum: bool) -> Vec<u8> {
        let cdata = match algo {
            1 => lz4_encode_simple(uncompressed),
            2 => zstd::stream::encode_all(std::io::Cursor::new(uncompressed), 1).unwrap(),
            _ => panic!("unsupported test algo"),
        };
        let total_blks = (20 + cdata.len()).div_ceil(BLK);
        let mut buf = vec![0u8; total_blks * BLK];
        put_u32(&mut buf, 0, cdata.len() as u32);
        let csum = if with_csum { f2fs_crc32(&cdata) } else { 0 };
        put_u32(&mut buf, 4, csum);
        buf[20..20 + cdata.len()].copy_from_slice(&cdata);
        buf
    }
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .env("PATH", "")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn build_rich_f2fs_image() -> (Vec<u8>, Vec<(&'static str, Vec<u8>)>) {
    let features =
        FEAT_SB_CHKSUM | FEAT_EXTRA_ATTR | FEAT_INODE_CRTIME | FEAT_COMPRESSION | FEAT_ENCRYPT;
    let mut b = F2fsBuilder::new("AndroidData", features);
    // Keep segment 0 for NODE blocks, segments 1..3 for DATA blocks so SSA entry_type stays clean!
    let mut node_off = 0u32;
    let mut data_off = 0u32;
    let mut alloc_node = |b: &mut F2fsBuilder, mark_sit: bool| {
        let blk = b.alloc_in_seg(0, node_off, mark_sit);
        node_off += 1;
        blk
    };
    let mut alloc_data = |b: &mut F2fsBuilder, mark_sit: bool| {
        let seg = 1 + (data_off / BPS);
        let off = data_off % BPS;
        let blk = b.alloc_in_seg(seg, off, mark_sit);
        data_off += 1;
        blk
    };

    // 1. Live inline file: /inline.txt (ino 10)
    let inline_content = b"hello from f2fs inline data!\n".to_vec();
    let ino10_blk = alloc_node(&mut b, true);
    let ino10 = F2fsBuilder::make_inode_block(
        10,
        0x81A4,
        F2FS_INLINE_DATA | F2FS_DATA_EXIST | F2FS_EXTRA_ATTR,
        inline_content.len() as u64,
        0,
        ROOT_INO,
        "inline.txt",
        2,
        Some(1_699_000_000),
        None,
        &[],
        Some(&inline_content),
        [0; 5],
    );
    b.blk_mut(ino10_blk).copy_from_slice(&ino10);
    b.set_ssa(ino10_blk, true, 10, 0);

    // 2. Live inline dentry directory: /sub (ino 11) containing /sub/nested.txt (ino 12)
    let nested_content = b"nested inside inline dentry dir".to_vec();
    let ino12_blk = alloc_node(&mut b, true);
    let ino12 = F2fsBuilder::make_inode_block(
        12,
        0x81A4,
        F2FS_INLINE_DATA | F2FS_DATA_EXIST,
        nested_content.len() as u64,
        0,
        11,
        "nested.txt",
        2,
        None,
        None,
        &[],
        Some(&nested_content),
        [0; 5],
    );
    b.blk_mut(ino12_blk).copy_from_slice(&ino12);
    b.set_ssa(ino12_blk, true, 12, 0);

    let sub_inline_len = (923 - 1) * 4;
    let sub_dentries = F2fsBuilder::make_inline_dentry(
        sub_inline_len,
        &[(11, ".", 2), (ROOT_INO, "..", 2), (12, "nested.txt", 1)],
    );
    let ino11_blk = alloc_node(&mut b, true);
    let ino11 = F2fsBuilder::make_inode_block(
        11,
        0x41ED,
        F2FS_INLINE_DENTRY,
        sub_inline_len as u64,
        0,
        ROOT_INO,
        "sub",
        2,
        None,
        None,
        &[],
        Some(&sub_dentries),
        [0; 5],
    );
    b.blk_mut(ino11_blk).copy_from_slice(&ino11);
    b.set_ssa(ino11_blk, true, 11, 0);

    // 3. Multi-block file via direct + indirect node (ino 13): 923 + 3 = 926 blocks?
    // Keep image compact: put 2 direct blocks in i_addr AND 2 blocks via i_nid[0] (direct node)!
    let mut big_content = vec![0u8; 923 * BLK + 2 * BLK];
    // Fill only the first two and last two blocks with non-zero patterns; middle 921 are sparse holes (NULL_ADDR).
    big_content[0..16].copy_from_slice(b"HEAD_OF_INDIRECT");
    big_content[BLK..BLK + 16].copy_from_slice(b"SECOND_DIRECT_BK");
    big_content[923 * BLK..923 * BLK + 17].copy_from_slice(b"INDIRECT_NODE_BK0");
    big_content[924 * BLK..924 * BLK + 17].copy_from_slice(b"INDIRECT_NODE_BK1");

    let mut i_addrs = vec![0u32; 923];
    let b0 = alloc_data(&mut b, true);
    b.blk_mut(b0)[..16].copy_from_slice(b"HEAD_OF_INDIRECT");
    b.set_ssa(b0, false, 13, 0);
    i_addrs[0] = b0;

    let b1 = alloc_data(&mut b, true);
    b.blk_mut(b1)[..16].copy_from_slice(b"SECOND_DIRECT_BK");
    b.set_ssa(b1, false, 13, 1);
    i_addrs[1] = b1;

    let ind0 = alloc_data(&mut b, true);
    b.blk_mut(ind0)[..17].copy_from_slice(b"INDIRECT_NODE_BK0");
    let ind1 = alloc_data(&mut b, true);
    b.blk_mut(ind1)[..17].copy_from_slice(b"INDIRECT_NODE_BK1");

    let dnode_nid = 14u32;
    let dnode_blk = alloc_node(&mut b, true);
    let dnode = F2fsBuilder::make_ptr_node(dnode_nid, 13, &[ind0, ind1], 2);
    b.blk_mut(dnode_blk).copy_from_slice(&dnode);
    b.set_ssa(dnode_blk, true, dnode_nid, 0);
    b.set_ssa(ind0, false, dnode_nid, 0);
    b.set_ssa(ind1, false, dnode_nid, 1);

    let ino13_blk = alloc_node(&mut b, true);
    let ino13 = F2fsBuilder::make_inode_block(
        13,
        0x81A4,
        0,
        big_content.len() as u64,
        0,
        ROOT_INO,
        "sparse_indirect.bin",
        2,
        None,
        None,
        &i_addrs,
        None,
        [dnode_nid, 0, 0, 0, 0],
    );
    b.blk_mut(ino13_blk).copy_from_slice(&ino13);
    b.set_ssa(ino13_blk, true, 13, 0);

    // 4. Transparent LZ4 compressed file (ino 15): 4-block cluster of repeated 'A's + tail.
    let lz4_plain = vec![b'A'; 4 * BLK];
    let lz4_cluster = F2fsBuilder::make_compressed_cluster(1, &lz4_plain, true);
    assert_eq!(lz4_cluster.len(), BLK);
    let lz4_blk = alloc_data(&mut b, true);
    b.blk_mut(lz4_blk).copy_from_slice(&lz4_cluster);
    b.set_ssa(lz4_blk, false, 15, 1);

    let ino15_blk = alloc_node(&mut b, true);
    let ino15 = F2fsBuilder::make_inode_block(
        15,
        0x81A4,
        F2FS_EXTRA_ATTR,
        lz4_plain.len() as u64,
        F2FS_COMPR_FL,
        ROOT_INO,
        "lz4.txt",
        2,
        Some(1_699_100_000),
        Some((1, 2, 1)), // LZ4, log_cluster_size=2 (4 blocks), checksum=1
        &[COMPRESS_ADDR, lz4_blk, 0, 0],
        None,
        [0; 5],
    );
    b.blk_mut(ino15_blk).copy_from_slice(&ino15);
    b.set_ssa(ino15_blk, true, 15, 0);

    // 5. Transparent Zstd compressed file (ino 16): 4-block cluster.
    let zstd_plain: Vec<u8> = b"ZSTD-F2FS-CLUSTER-DATA-"
        .iter()
        .copied()
        .cycle()
        .take(4 * BLK)
        .collect();
    let zstd_cluster = F2fsBuilder::make_compressed_cluster(2, &zstd_plain, true);
    assert_eq!(zstd_cluster.len(), BLK);
    let zstd_blk = alloc_data(&mut b, true);
    b.blk_mut(zstd_blk).copy_from_slice(&zstd_cluster);
    b.set_ssa(zstd_blk, false, 16, 1);

    let ino16_blk = alloc_node(&mut b, true);
    let ino16 = F2fsBuilder::make_inode_block(
        16,
        0x81A4,
        F2FS_EXTRA_ATTR,
        zstd_plain.len() as u64,
        F2FS_COMPR_FL,
        ROOT_INO,
        "zstd.dat",
        2,
        Some(1_699_200_000),
        Some((2, 2, 1)), // Zstd, log_cluster_size=2 (4 blocks), checksum=1
        &[COMPRESS_ADDR, zstd_blk, 0, 0],
        None,
        [0; 5],
    );
    b.blk_mut(ino16_blk).copy_from_slice(&ino16);
    b.set_ssa(ino16_blk, true, 16, 0);

    // 6. fscrypt encrypted file (ino 17): ciphertext must never be passed off as plaintext.
    let enc_blk = alloc_data(&mut b, true);
    b.blk_mut(enc_blk).fill(0xCC);
    b.set_ssa(enc_blk, false, 17, 0);
    let ino17_blk = alloc_node(&mut b, true);
    let ino17 = F2fsBuilder::make_inode_block(
        17,
        0x8180,
        0,
        256,
        F2FS_ENCRYPT_FL,
        ROOT_INO,
        "secret.enc",
        2,
        None,
        None,
        &[enc_blk],
        None,
        [0; 5],
    );
    b.blk_mut(ino17_blk).copy_from_slice(&ino17);
    b.set_ssa(ino17_blk, true, 17, 0);

    // 7. Deleted file from CP Pack 1 (ino 20): existed in CP1 root dir, absent in CP2 root dir!
    let cp1_deleted_content = b"recovered-from-f2fs-cp1-pre-deletion".to_vec();
    let ino20_blk = alloc_node(&mut b, false);
    let ino20 = F2fsBuilder::make_inode_block(
        20,
        0x81A4,
        F2FS_INLINE_DATA | F2FS_DATA_EXIST,
        cp1_deleted_content.len() as u64,
        0,
        ROOT_INO,
        "gone_in_cp2.txt",
        1,
        None,
        None,
        &[],
        Some(&cp1_deleted_content),
        [0; 5],
    );
    b.blk_mut(ino20_blk).copy_from_slice(&ino20);

    // Root dir for CP1 (regular dentry block, has inline.txt + gone_in_cp2.txt)
    let root_cp1_dentry_blk = alloc_data(&mut b, false);
    let root_cp1_dentry = F2fsBuilder::make_dentry_block(&[
        (ROOT_INO, ".", 2),
        (ROOT_INO, "..", 2),
        (10, "inline.txt", 1),
        (20, "gone_in_cp2.txt", 1),
    ]);
    b.blk_mut(root_cp1_dentry_blk)
        .copy_from_slice(&root_cp1_dentry);
    let root_cp1_blk = alloc_node(&mut b, false);
    let root_cp1 = F2fsBuilder::make_inode_block(
        ROOT_INO,
        0x41ED,
        0,
        BLK as u64,
        0,
        ROOT_INO,
        "/",
        1,
        None,
        None,
        &[root_cp1_dentry_blk],
        None,
        [0; 5],
    );
    b.blk_mut(root_cp1_blk).copy_from_slice(&root_cp1);

    // Root dir for CP2 (live, has inline.txt, sub/, sparse_indirect.bin, lz4.txt, zstd.dat, secret.enc)
    let root_cp2_dentry_blk = alloc_data(&mut b, true);
    let root_cp2_dentry = F2fsBuilder::make_dentry_block(&[
        (ROOT_INO, ".", 2),
        (ROOT_INO, "..", 2),
        (10, "inline.txt", 1),
        (11, "sub", 2),
        (13, "sparse_indirect.bin", 1),
        (15, "lz4.txt", 1),
        (16, "zstd.dat", 1),
        (17, "secret.enc", 1),
    ]);
    b.blk_mut(root_cp2_dentry_blk)
        .copy_from_slice(&root_cp2_dentry);
    b.set_ssa(root_cp2_dentry_blk, false, ROOT_INO, 0);
    let root_cp2_blk = alloc_node(&mut b, true);
    let root_cp2 = F2fsBuilder::make_inode_block(
        ROOT_INO,
        0x41ED,
        0,
        BLK as u64,
        0,
        ROOT_INO,
        "/",
        2,
        None,
        None,
        &[root_cp2_dentry_blk],
        None,
        [0; 5],
    );
    b.blk_mut(root_cp2_blk).copy_from_slice(&root_cp2);
    b.set_ssa(root_cp2_blk, true, ROOT_INO, 0);

    // 8. Uncollected orphan inode (ino 30) with FULL SSA corroboration -> VERIFIED!
    let orphan_content = b"orphan-file-ssa-corroborated!".to_vec();
    let orphan_data_blk = alloc_data(&mut b, false);
    b.blk_mut(orphan_data_blk)[..orphan_content.len()].copy_from_slice(&orphan_content);
    b.set_ssa(orphan_data_blk, false, 30, 0);
    let orphan_ino_blk = alloc_node(&mut b, false);
    let orphan_ino = F2fsBuilder::make_inode_block(
        30,
        0x81A4,
        0,
        orphan_content.len() as u64,
        0,
        ROOT_INO,
        "orphan_ok.txt",
        1,
        None,
        None,
        &[orphan_data_blk],
        None,
        [0; 5],
    );
    b.blk_mut(orphan_ino_blk).copy_from_slice(&orphan_ino);
    b.set_ssa(orphan_ino_blk, true, 30, 0);

    // 9. Uncollected orphan inode (ino 31) whose DATA block lacks SSA match -> PARTIAL (never VERIFIED)!
    let orphan_part_blk = alloc_data(&mut b, false);
    b.blk_mut(orphan_part_blk)[..12].copy_from_slice(b"partial-data");
    // Intentionally wrong SSA owner for data block:
    b.set_ssa(orphan_part_blk, false, 999, 0);
    let orphan_part_ino_blk = alloc_node(&mut b, false);
    let orphan_part_ino = F2fsBuilder::make_inode_block(
        31,
        0x81A4,
        0,
        12,
        0,
        ROOT_INO,
        "orphan_partial.txt",
        1,
        None,
        None,
        &[orphan_part_blk],
        None,
        [0; 5],
    );
    b.blk_mut(orphan_part_ino_blk)
        .copy_from_slice(&orphan_part_ino);
    b.set_ssa(orphan_part_ino_blk, true, 31, 0);

    // 10. Uncollected orphan inode (ino 32) whose data block is all zeros -> TRIMMED_SUSPECT!
    let orphan_zero_blk = alloc_data(&mut b, false);
    b.set_ssa(orphan_zero_blk, false, 32, 0);
    let orphan_zero_ino_blk = alloc_node(&mut b, false);
    let orphan_zero_ino = F2fsBuilder::make_inode_block(
        32,
        0x81A4,
        0,
        64,
        0,
        ROOT_INO,
        "orphan_zero.bin",
        1,
        None,
        None,
        &[orphan_zero_blk],
        None,
        [0; 5],
    );
    b.blk_mut(orphan_zero_ino_blk)
        .copy_from_slice(&orphan_zero_ino);
    b.set_ssa(orphan_zero_ino_blk, true, 32, 0);

    // NAT set 0 (for CP1, ver=1)
    b.write_nat_entry(0, ROOT_INO, ROOT_INO, root_cp1_blk);
    b.write_nat_entry(0, 10, 10, ino10_blk);
    b.write_nat_entry(0, 20, 20, ino20_blk);

    // NAT set 1 (for CP2, ver=2) — plus override ino 16 via CP2 NAT journal!
    b.write_nat_entry(1, ROOT_INO, ROOT_INO, root_cp2_blk);
    b.write_nat_entry(1, 10, 10, ino10_blk);
    b.write_nat_entry(1, 11, 11, ino11_blk);
    b.write_nat_entry(1, 12, 12, ino12_blk);
    b.write_nat_entry(1, 13, 13, ino13_blk);
    b.write_nat_entry(1, dnode_nid, 13, dnode_blk);
    b.write_nat_entry(1, 15, 15, ino15_blk);
    b.write_nat_entry(1, 17, 17, ino17_blk);
    // Note: ino 16 (zstd.dat) is ONLY in CP2's NAT journal to prove NAT journal resolution works!

    // SIT set 0 (for CP2)
    b.write_sit_table(0);
    b.write_ssa();

    // Write dual checkpoint packs (CP1 ver=1 uses NAT set 0; CP2 ver=2 uses NAT set 1 + NAT journal for ino 16).
    b.write_cp_pack(1, 1, CP_UMOUNT_FLAG, 0, 0, &[]);
    b.write_cp_pack(2, 2, CP_UMOUNT_FLAG, 0, 1, &[(16, 16, ino16_blk)]);

    let expected = vec![
        ("/inline.txt", inline_content),
        ("/sub/nested.txt", nested_content),
        ("/sparse_indirect.bin", big_content),
        ("/lz4.txt", lz4_plain),
        ("/zstd.dat", zstd_plain),
        ("/gone_in_cp2.txt", cp1_deleted_content),
        ("/__f2fs_orphan__/orphan_ok.txt", orphan_content),
    ];
    let _ = (alloc_node, alloc_data);
    (b.img, expected)
}

#[test]
fn f2fs_end_to_end_live_checkpoint_orphan_compress_encrypt_only_and_dump() {
    let dir = workdir("e2e");
    let img_path = dir.join("android.img");
    let (raw, expected) = build_rich_f2fs_image();
    fs::write(&img_path, &raw).unwrap();
    let before = file_sha256(&img_path);

    // 1. devices detects F2FS with UTF-16LE volume label.
    let (code, stdout, stderr) = run(&["devices", "--source", img_path.to_str().unwrap()]);
    assert_eq!(code, 0, "devices failed: {stderr}");
    let dev: Value = serde_json::from_str(&stdout).unwrap();
    let whole = &dev["regions"][0];
    assert_eq!(whole["fs"], "f2fs");
    assert_eq!(whole["readable"], true);
    assert_eq!(whole["label"], "AndroidData");

    // 2. inspect --live-tree reports full MACB timestamps, compression, and honest F2FS_ENCRYPTED.
    let (code, stdout, stderr) = run(&[
        "inspect",
        "--source",
        img_path.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert_eq!(code, 0, "inspect failed: {stderr}");
    let insp: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(insp["filesystem"], "f2fs");
    assert_eq!(insp["label"], "AndroidData");
    assert_eq!(insp["encrypt_enabled"], true);
    assert_eq!(insp["checkpoint"]["checkpoint_ver"], 2);
    assert_eq!(insp["previous_checkpoint"]["checkpoint_ver"], 1);
    assert!(
        insp["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("F2FS_ENCRYPTED"))
    );
    let tree = insp["live_tree"].as_array().unwrap();
    let find_live = |p: &str| tree.iter().find(|e| e["path"] == p).unwrap();
    assert_eq!(find_live("/inline.txt")["crtime"], 1_699_000_000);
    assert_eq!(
        find_live("/inline.txt")["sha256"],
        sha256(
            &expected
                .iter()
                .find(|(p, _)| *p == "/inline.txt")
                .unwrap()
                .1
        )
    );
    assert_eq!(
        find_live("/lz4.txt")["sha256"],
        sha256(&expected.iter().find(|(p, _)| *p == "/lz4.txt").unwrap().1)
    );
    assert_eq!(
        find_live("/zstd.dat")["sha256"],
        sha256(&expected.iter().find(|(p, _)| *p == "/zstd.dat").unwrap().1)
    );
    assert_eq!(find_live("/secret.enc")["problem"], "F2FS_ENCRYPTED");
    assert!(find_live("/secret.enc")["sha256"].is_null());

    // 3. scan --full + filter --json verifies all 3 tiers & honest status grading.
    let catalog = dir.join("f2fs.sqlite");
    let (code, stdout, stderr) = run(&[
        "scan",
        "--full",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "scan failed: {stderr}");
    let scan: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(scan["filesystem"], "f2fs");
    assert!(scan["live_files"].as_u64().unwrap() >= 6);
    assert!(scan["deleted_files"].as_u64().unwrap() >= 4);

    let (code, stdout, stderr) = run(&[
        "filter",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "filter failed: {stderr}");
    let flt: Value = serde_json::from_str(&stdout).unwrap();
    let files = flt["files"].as_array().unwrap();
    let find_f = |p: &str| {
        files
            .iter()
            .find(|e| e["path"] == p)
            .unwrap_or_else(|| panic!("missing {p}; got {files:?}"))
    };
    assert_eq!(find_f("/gone_in_cp2.txt")["engine"], "checkpoint");
    assert_eq!(find_f("/gone_in_cp2.txt")["status"], "VERIFIED");
    assert_eq!(find_f("/__f2fs_orphan__/orphan_ok.txt")["engine"], "orphan");
    assert_eq!(
        find_f("/__f2fs_orphan__/orphan_ok.txt")["status"],
        "VERIFIED"
    );
    assert_eq!(
        find_f("/__f2fs_orphan__/orphan_partial.txt")["status"],
        "PARTIAL"
    );
    assert_eq!(
        find_f("/__f2fs_orphan__/orphan_zero.bin")["status"],
        "TRIMMED_SUSPECT"
    );
    assert!(
        find_f("/secret.enc")["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "F2FS_ENCRYPTED")
    );

    // 4. dump full recovery and verify SHA-256 of every expected plaintext file.
    let out_dir = dir.join("recovered");
    let (code, stdout, stderr) = run(&[
        "dump",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        out_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "dump failed: {stderr}");
    let manifest: Value = serde_json::from_str(&stdout).unwrap();
    let dumped = manifest["files"].as_array().unwrap();
    for (path, bytes) in &expected {
        let row = dumped
            .iter()
            .find(|r| r["path"] == *path)
            .unwrap_or_else(|| panic!("missing dumped {path}"));
        assert_eq!(
            row["content_sha256"],
            sha256(bytes),
            "hash mismatch for {path}"
        );
        let disk_path = out_dir.join(row["output"].as_str().unwrap());
        assert_eq!(
            file_sha256(&disk_path),
            sha256(bytes),
            "file mismatch for {path}"
        );
    }
    // Encrypted file must never be reported as ok or contain raw 0xCC ciphertext bytes.
    let enc_row = dumped
        .iter()
        .find(|r| r["path"] == "/secret.enc")
        .expect("missing /secret.enc in manifest");
    assert_eq!(enc_row["ok"], false);
    let enc_bytes = fs::read(out_dir.join(enc_row["output"].as_str().unwrap())).unwrap();
    assert_eq!(enc_bytes.len(), 256);
    assert!(enc_bytes.iter().all(|&b| b == 0));

    // 5. Targeted --only skips full-source hash and recovers matching file.
    let only_out = dir.join("only_out");
    let (code, stdout, stderr) = run(&[
        "scan",
        "--source",
        img_path.to_str().unwrap(),
        "--only",
        "gone_in_cp2.txt",
        "--json",
    ]);
    assert_eq!(code, 0, "targeted scan failed: {stderr}");
    let tscan: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(tscan["scan_kind"], "targeted");
    assert_eq!(tscan["filesystem"], "f2fs");
    assert_eq!(tscan["files"].as_array().unwrap().len(), 1);
    assert!(tscan["source_sha256"].is_null());

    let (code, stdout, stderr) = run(&[
        "dump",
        "--source",
        img_path.to_str().unwrap(),
        "--only",
        "zstd.dat",
        "--target",
        only_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "targeted dump failed: {stderr}");
    let only_manifest: Value = serde_json::from_str(&stdout).unwrap();
    let only_row = &only_manifest["files"][0];
    let zstd_expected = &expected.iter().find(|(p, _)| *p == "/zstd.dat").unwrap().1;
    assert_eq!(
        file_sha256(&only_out.join(only_row["output"].as_str().unwrap())),
        sha256(zstd_expected)
    );

    // 6. journal, timeline, and plan work cleanly.
    let (code, stdout, stderr) =
        run(&["journal", "--source", img_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "journal failed: {stderr}");
    let j: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(j["filesystem"], "f2fs");
    assert_eq!(j["checkpoints"], 2);

    let (code, stdout, stderr) =
        run(&["timeline", "--source", img_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "timeline failed: {stderr}");
    let tl: Value = serde_json::from_str(&stdout).unwrap();
    assert!(!tl.as_array().unwrap().is_empty());

    let (code, stdout, stderr) = run(&["plan", "--source", img_path.to_str().unwrap()]);
    assert_eq!(code, 0, "plan failed: {stderr}");
    let pl: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(pl["filesystem"], "f2fs");

    // 7. Evidence image remained bit-for-bit untouched.
    assert_eq!(file_sha256(&img_path), before);
}

#[test]
fn f2fs_check_valid_corrupt_cp_crc_backup_sb_and_repair_refusal() {
    let dir = workdir("check");
    let (raw, _) = build_rich_f2fs_image();

    // Valid image check succeeds with repair_supported = false.
    let valid_path = dir.join("valid.img");
    fs::write(&valid_path, &raw).unwrap();
    let (code, stdout, stderr) =
        run(&["check", "--source", valid_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "check failed: {stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["filesystem"], "f2fs");
    assert_eq!(rep["ok"], true, "unexpected issues: {:?}", rep["issues"]);
    assert_eq!(rep["repair_supported"], false);
    assert_eq!(rep["bytes_written"], 0);

    // --repair is honestly refused with F2FS_REPAIR_UNSUPPORTED.
    let (code, _, stderr) = run(&[
        "check",
        "--source",
        valid_path.to_str().unwrap(),
        "--repair",
    ]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("F2FS_REPAIR_UNSUPPORTED"),
        "stderr: {stderr}"
    );

    // Corrupt CP Pack 2 CRC32 -> check reports F2FS_CP_CHECKSUM_BAD and falls back to CP Pack 1!
    let mut bad_cp = raw.clone();
    let cp2_off = (CP_BLK + BPS) as usize * BLK;
    bad_cp[cp2_off + 4092] ^= 0xFF;
    let bad_cp_path = dir.join("bad_cp.img");
    fs::write(&bad_cp_path, &bad_cp).unwrap();
    let (code, stdout, stderr) =
        run(&["check", "--source", bad_cp_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "check bad_cp failed: {stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["ok"], false);
    assert!(
        rep["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "F2FS_CP_CHECKSUM_BAD"),
        "issues: {:?}",
        rep["issues"]
    );

    // Zero SB0 -> check reports F2FS_SB0_DAMAGED and inspect falls back cleanly to SB1!
    let mut bad_sb = raw.clone();
    bad_sb[1024..1024 + 3072].fill(0);
    let bad_sb_path = dir.join("bad_sb0.img");
    fs::write(&bad_sb_path, &bad_sb).unwrap();
    let (code, stdout, stderr) = run(&[
        "inspect",
        "--source",
        bad_sb_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "inspect bad_sb0 failed: {stderr}");
    let insp: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(insp["superblock_source"], "backup");
    assert!(
        insp["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("BACKUP_SUPERBLOCK"))
    );

    let (code, stdout, stderr) =
        run(&["check", "--source", bad_sb_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "check bad_sb0 failed: {stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        rep["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "F2FS_SB0_DAMAGED")
    );

    // Corrupt SIT valid count for segment 0 -> check reports F2FS_SIT_COUNT_MISMATCH.
    let mut bad_sit = raw.clone();
    let sit0_off = SIT_BLK as usize * BLK;
    put_u16(&mut bad_sit, sit0_off, 99);
    let bad_sit_path = dir.join("bad_sit.img");
    fs::write(&bad_sit_path, &bad_sit).unwrap();
    let (code, stdout, stderr) = run(&[
        "check",
        "--source",
        bad_sit_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "check bad_sit failed: {stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["ok"], false);
    assert!(
        rep["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "F2FS_SIT_COUNT_MISMATCH"),
        "issues: {:?}",
        rep["issues"]
    );

    // Corrupt SSA entry for segment 0, block 0 (live inode 10) -> check reports F2FS_SSA_MISMATCH.
    let mut bad_ssa = raw;
    let ssa0_off = SSA_BLK as usize * BLK;
    put_u32(&mut bad_ssa, ssa0_off, 777);
    let bad_ssa_path = dir.join("bad_ssa.img");
    fs::write(&bad_ssa_path, &bad_ssa).unwrap();
    let (code, stdout, stderr) = run(&[
        "check",
        "--source",
        bad_ssa_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "check bad_ssa failed: {stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["ok"], false);
    assert!(
        rep["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "F2FS_SSA_MISMATCH"),
        "issues: {:?}",
        rep["issues"]
    );
}

#[test]
fn f2fs_encrypted_directory_is_reported_honestly_without_parsing_names() {
    let dir = workdir("encdir");
    let mut b = F2fsBuilder::new("EncDir", FEAT_SB_CHKSUM | FEAT_ENCRYPT);
    // Root directory marked with F2FS_ENCRYPT_FL and filled with non-UTF-8 garbage dentries.
    let dentry_blk = b.alloc_in_seg(1, 0, true);
    b.blk_mut(dentry_blk).fill(0xFE);
    b.set_ssa(dentry_blk, false, ROOT_INO, 0);
    let root_blk = b.alloc_in_seg(0, 0, true);
    let root = F2fsBuilder::make_inode_block(
        ROOT_INO,
        0x41ED,
        0,
        BLK as u64,
        F2FS_ENCRYPT_FL,
        ROOT_INO,
        "/",
        1,
        None,
        None,
        &[dentry_blk],
        None,
        [0; 5],
    );
    b.blk_mut(root_blk).copy_from_slice(&root);
    b.set_ssa(root_blk, true, ROOT_INO, 0);
    b.write_nat_entry(0, ROOT_INO, ROOT_INO, root_blk);
    b.write_sit_table(0);
    b.write_ssa();
    b.write_cp_pack(1, 1, CP_UMOUNT_FLAG, 0, 0, &[]);

    let img = dir.join("encdir.img");
    fs::write(&img, &b.img).unwrap();
    let (code, stdout, stderr) = run(&[
        "inspect",
        "--source",
        img.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert_eq!(code, 0, "inspect encdir failed: {stderr}");
    let insp: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(insp["encrypt_enabled"], true);
    let tree = insp["live_tree"].as_array().unwrap();
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0]["path"], "/");
    assert_eq!(tree[0]["encrypted"], true);
    assert_eq!(tree[0]["problem"], "F2FS_ENCRYPTED");
}
