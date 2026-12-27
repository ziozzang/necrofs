use super::ext::{apply_ext, plan_ext};
use crate::fs_ext::{kernel_crc32c, layout::*, live, superblock::Superblock};
use crate::safety::reader::BlockReader;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;

fn put16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn set_bit(bm: &mut [u8], idx: usize) {
    bm[idx / 8] |= 1 << (idx % 8);
}
fn get_bit(bm: &[u8], idx: usize) -> bool {
    (bm[idx / 8] & (1 << (idx % 8))) != 0
}
fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn file_sha256(path: &Path) -> String {
    sha256_hex(&std::fs::read(path).unwrap())
}

fn has_backup(group: u64, sparse: bool) -> bool {
    !sparse
        || group == 0
        || group == 1
        || [3u64, 5, 7].iter().any(|&base| {
            let mut n = group;
            while n > 1 && n.is_multiple_of(base) {
                n /= base;
            }
            n == 1
        })
}

fn assert_e2fsck_ok(img_path: &Path, offset: u64, len: u64, label: &str) {
    #[cfg(target_os = "linux")]
    {
        let e2fsck = Path::new("/sbin/e2fsck");
        assert!(e2fsck.exists(), "/sbin/e2fsck must exist on Linux host");
        let dir = tempfile::tempdir().unwrap();
        let slice_path = dir.path().join("slice.img");
        let full = std::fs::read(img_path).unwrap();
        let end = (offset + len) as usize;
        std::fs::write(&slice_path, &full[offset as usize..end]).unwrap();
        let out = std::process::Command::new(e2fsck)
            .args(["-fn", slice_path.to_str().unwrap()])
            .output()
            .expect("run e2fsck");
        if !out.status.success() {
            let dbg = std::process::Command::new("/sbin/debugfs")
                .args(["-R", "stat <8>", slice_path.to_str().unwrap()])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            let sb_j = std::process::Command::new("/sbin/dumpe2fs")
                .args(["-h", slice_path.to_str().unwrap()])
                .output()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .filter(|l| {
                            l.contains("Journal")
                                || l.contains("journal")
                                || l.contains("UUID")
                                || l.contains("Block size")
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            panic!(
                "e2fsck -fn FAILED for {label} (status={}):\nstdout:\n{}\nstderr:\n{}\nstat<8>:\n{dbg}\nsb:\n{sb_j}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (img_path, offset, len, label);
    }
}

fn read_live_map(img_path: &Path, offset: u64, len: u64) -> BTreeMap<String, (u32, String, u64)> {
    let meta = img_path.metadata().unwrap();
    let mut reader = BlockReader::open(img_path, &meta).unwrap();
    reader.narrow(offset, len).unwrap();
    let fs = Superblock::read(&mut reader).unwrap();
    let entries = live::walk(&mut reader, &fs).unwrap();
    let mut map = BTreeMap::new();
    for e in entries {
        if e.kind == "file" {
            map.insert(e.path, (e.inode, e.sha256.unwrap(), e.size));
        }
    }
    map
}

fn read_super(img_path: &Path, offset: u64, len: u64) -> Superblock {
    let meta = img_path.metadata().unwrap();
    let mut reader = BlockReader::open(img_path, &meta).unwrap();
    reader.narrow(offset, len).unwrap();
    Superblock::read(&mut reader).unwrap()
}

fn crc32c_sb(sb: &mut [u8]) {
    let sum = kernel_crc32c(u32::MAX, &sb[..0x3fc]);
    put32(sb, 0x3fc, sum);
}

fn crc32c_gd(seed: u32, g: u32, gd: &mut [u8]) {
    let mut sum = kernel_crc32c(seed, &g.to_le_bytes());
    sum = kernel_crc32c(sum, &gd[..BG_CHECKSUM]);
    sum = kernel_crc32c(sum, &[0, 0]);
    if gd.len() > BG_CHECKSUM + 2 {
        sum = kernel_crc32c(sum, &gd[BG_CHECKSUM + 2..]);
    }
    put16(gd, BG_CHECKSUM, (sum & 0xffff) as u16);
}

fn crc32c_inode(seed: u32, ino: u32, inode: &mut [u8]) {
    let generation = u32::from_le_bytes(inode[I_GENERATION..I_GENERATION + 4].try_into().unwrap());
    let extra = if inode.len() > I_EXTRA_SIZE {
        usize::from(u16::from_le_bytes(
            inode[I_EXTRA_SIZE..I_EXTRA_SIZE + 2].try_into().unwrap(),
        ))
    } else {
        0
    };
    let has_hi = inode.len() >= 0x84 && 0x84 <= I_EXTRA_SIZE + extra;
    let mut sum = kernel_crc32c(seed, &ino.to_le_bytes());
    sum = kernel_crc32c(sum, &generation.to_le_bytes());
    sum = kernel_crc32c(sum, &inode[..0x7c]);
    sum = kernel_crc32c(sum, &[0, 0]);
    if has_hi {
        sum = kernel_crc32c(sum, &inode[0x7e..0x82]);
        sum = kernel_crc32c(sum, &[0, 0]);
        sum = kernel_crc32c(sum, &inode[0x84..]);
        put16(inode, 0x82, (sum >> 16) as u16);
    } else {
        sum = kernel_crc32c(sum, &inode[0x7e..]);
    }
    put16(inode, 0x7c, (sum & 0xffff) as u16);
}

fn crc32c_dirblock(seed: u32, ino: u32, generation: u32, blk: &mut [u8]) {
    let tail = blk.len() - 12;
    put32(&mut blk[tail..], 0, 0);
    put16(&mut blk[tail..], 4, 12);
    blk[tail + 6] = 0;
    blk[tail + 7] = 0xde;
    let mut sum = kernel_crc32c(seed, &ino.to_le_bytes());
    sum = kernel_crc32c(sum, &generation.to_le_bytes());
    sum = kernel_crc32c(sum, &blk[..tail]);
    let end = blk.len();
    put32(&mut blk[end - 4..], 0, sum);
}

fn crc32c_ext_block(seed: u32, ino: u32, generation: u32, blk: &mut [u8]) {
    let end = blk.len();
    let mut sum = kernel_crc32c(seed, &ino.to_le_bytes());
    sum = kernel_crc32c(sum, &generation.to_le_bytes());
    sum = kernel_crc32c(sum, &blk[..end - 4]);
    put32(&mut blk[end - 4..], 0, sum);
}

fn crc32c_xattr_block(seed: u32, pblk: u64, blk: &mut [u8]) {
    let mut sum = kernel_crc32c(seed, &pblk.to_le_bytes());
    sum = kernel_crc32c(sum, &blk[..0x10]);
    sum = kernel_crc32c(sum, &[0, 0, 0, 0]);
    sum = kernel_crc32c(sum, &blk[0x14..]);
    put32(blk, 0x10, sum);
}

fn crc32c_dx_block(seed: u32, ino: u32, generation: u32, is_root: bool, blk: &mut [u8]) {
    let count_off = if is_root { 0x20 } else { 0x08 };
    let count = usize::from(u16::from_le_bytes(
        blk[count_off + 2..count_off + 4].try_into().unwrap(),
    ));
    let tail = blk.len() - 8;
    put32(&mut blk[tail..], 0, 0);
    let mut sum = kernel_crc32c(seed, &ino.to_le_bytes());
    sum = kernel_crc32c(sum, &generation.to_le_bytes());
    sum = kernel_crc32c(sum, &blk[..count_off + count * 8]);
    sum = kernel_crc32c(sum, &blk[tail..tail + 4]);
    sum = kernel_crc32c(sum, &[0, 0, 0, 0]);
    put32(&mut blk[tail + 4..], 0, sum);
}

/// Minimal pure-Rust synthetic Ext2/3/4 image builder for thorough offline resizer testing.
struct ExtBuilder {
    bs: usize,
    bpg: usize,
    ipg: usize,
    total_blocks: usize,
    inode_size: usize,
    desc_size: usize,
    first_data: usize,
    reserved_gdt: usize,
    compat: u32,
    incompat: u32,
    ro_compat: u32,
    uuid: [u8; 16],
    seed: u32,
    img: Vec<u8>,
    bb: Vec<Vec<u8>>,
    ib: Vec<Vec<u8>>,
    used_dirs: Vec<u32>,
    meta_layout: Vec<(usize, usize, usize)>, // (bb_blk, ib_blk, it_blk) per group
    itable_blks: usize,
    gdt_blks: usize,
    groups: usize,
    inode_gens: HashMap<u32, u32>,
    inode_links: HashMap<u32, u16>,
    dir_entries: HashMap<u32, Vec<(u32, u8, Vec<u8>)>>,
    dir_blocks: HashMap<u32, Vec<u64>>,
    dir_is_htree: HashMap<u32, bool>,
}

impl ExtBuilder {
    #[allow(clippy::too_many_arguments)]
    fn new(
        bs: usize,
        bpg: usize,
        ipg: usize,
        total_blocks: usize,
        inode_size: usize,
        ext4: bool,
        with_journal: bool,
        reserved_gdt: usize,
    ) -> Self {
        let first_data = usize::from(bs == 1024);
        let groups = (total_blocks - first_data).div_ceil(bpg);
        let desc_size = if ext4 { 64 } else { 32 };
        let itable_blks = (ipg * inode_size).div_ceil(bs);
        let gdt_blks = (groups * desc_size).div_ceil(bs);
        let compat = if with_journal { 0x4 } else { 0 }
            | if reserved_gdt > 0 { 0x10 } else { 0 }
            | if ext4 { 0x20 | 0x8 } else { 0 };
        let incompat = 0x2 | if ext4 { 0x40 | 0x80 } else { 0 };
        let ro_compat = 0x1
            | if ext4 {
                0x2 | 0x8 | 0x20 | 0x40 | 0x400
            } else {
                0
            };
        let uuid = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01,
        ];
        let seed = kernel_crc32c(u32::MAX, &uuid);
        let sparse = ro_compat & 1 != 0;
        let mut bb = vec![vec![0u8; bs]; groups];
        let mut ib = vec![vec![0u8; bs]; groups];
        let mut meta_layout = Vec::with_capacity(groups);

        for g in 0..groups {
            let base = first_data + g * bpg;
            let grp_len = (total_blocks - base).min(bpg);
            let backup_meta = if has_backup(g as u64, sparse) {
                1 + gdt_blks + reserved_gdt
            } else {
                0
            };
            let bb_blk = base + backup_meta;
            let ib_blk = bb_blk + 1;
            let it_blk = ib_blk + 1;
            assert!(
                backup_meta + 2 + itable_blks < grp_len,
                "group {g} too small for metadata"
            );
            for b in 0..backup_meta + 2 + itable_blks {
                set_bit(&mut bb[g], b);
            }
            for b in grp_len..bs * 8 {
                set_bit(&mut bb[g], b);
            }
            for i in ipg..bs * 8 {
                set_bit(&mut ib[g], i);
            }
            meta_layout.push((bb_blk, ib_blk, it_blk));
        }
        // Reserve inodes 1..=10 (first_ino = 11).
        for ino in 1..=10usize {
            set_bit(&mut ib[0], ino - 1);
        }

        Self {
            bs,
            bpg,
            ipg,
            total_blocks,
            inode_size,
            desc_size,
            first_data,
            reserved_gdt,
            compat,
            incompat,
            ro_compat,
            uuid,
            seed,
            img: vec![0u8; total_blocks * bs],
            bb,
            ib,
            used_dirs: vec![0u32; groups],
            meta_layout,
            itable_blks,
            gdt_blks,
            groups,
            inode_gens: HashMap::new(),
            inode_links: HashMap::new(),
            dir_entries: HashMap::new(),
            dir_blocks: HashMap::new(),
            dir_is_htree: HashMap::new(),
        }
    }

    fn ext4(&self) -> bool {
        self.ro_compat & 0x400 != 0
    }

    fn alloc_block_in(&mut self, group: usize, min_rel: usize) -> u64 {
        let base = self.first_data + group * self.bpg;
        let limit = (self.total_blocks - base).min(self.bpg);
        for rel in min_rel..limit {
            if !get_bit(&self.bb[group], rel) {
                set_bit(&mut self.bb[group], rel);
                return (base + rel) as u64;
            }
        }
        panic!("no free block in group {group}");
    }

    fn alloc_inode_in(&mut self, group: usize, is_dir: bool) -> u32 {
        for local in 0..self.ipg {
            let ino = (group * self.ipg + local + 1) as u32;
            if ino < 11 {
                continue;
            }
            if !get_bit(&self.ib[group], local) {
                set_bit(&mut self.ib[group], local);
                if is_dir {
                    self.used_dirs[group] += 1;
                }
                let generation = 0x1000 + ino * 17;
                self.inode_gens.insert(ino, generation);
                return ino;
            }
        }
        panic!("no free inode in group {group}");
    }

    fn write_block(&mut self, blk: u64, data: &[u8]) {
        let off = blk as usize * self.bs;
        self.img[off..off + self.bs].copy_from_slice(data);
    }

    fn write_inode(&mut self, ino: u32, raw: &[u8]) {
        let idx = (ino - 1) as usize;
        let g = idx / self.ipg;
        let local = idx % self.ipg;
        let it_blk = self.meta_layout[g].2;
        let off = it_blk * self.bs + local * self.inode_size;
        let mut copy = raw.to_vec();
        if self.ext4() {
            crc32c_inode(self.seed, ino, &mut copy);
        }
        self.img[off..off + self.inode_size].copy_from_slice(&copy);
    }

    fn new_raw_inode(
        &self,
        mode: u16,
        size: u64,
        blocks_512: u64,
        links: u16,
        generation: u32,
        flags: u32,
    ) -> Vec<u8> {
        let mut ino = vec![0u8; self.inode_size];
        put16(&mut ino, I_MODE, mode);
        put32(&mut ino, I_SIZE_LO, size as u32);
        put32(&mut ino, I_ATIME, 1_700_000_000);
        put32(&mut ino, I_CTIME, 1_700_000_000);
        put32(&mut ino, I_MTIME, 1_700_000_000);
        put16(&mut ino, I_LINKS, links);
        put32(&mut ino, 0x1c, blocks_512 as u32);
        put32(&mut ino, I_FLAGS, flags);
        put32(&mut ino, I_GENERATION, generation);
        if mode & 0xf000 == 0x8000 || mode & 0xf000 == 0x4000 {
            put32(&mut ino, I_SIZE_HI, (size >> 32) as u32);
        }
        if self.inode_size > 128 {
            put16(&mut ino, I_EXTRA_SIZE, 32);
        }
        ino
    }

    fn set_extents_root(&self, inode: &mut [u8], runs: &[(u32, u64, u16)]) {
        assert!(runs.len() <= 4);
        let root = &mut inode[I_BLOCK..I_BLOCK + 60];
        root.fill(0);
        put16(root, EH_MAGIC, 0xf30a);
        put16(root, EH_ENTRIES, runs.len() as u16);
        put16(root, EH_MAX, 4);
        put16(root, EH_DEPTH, 0);
        for (i, &(logical, phys, len)) in runs.iter().enumerate() {
            let off = EH_BYTES + i * EXTENT_BYTES;
            put32(root, off + EE_LOGICAL, logical);
            put16(root, off + EE_LEN, len);
            put16(root, off + EE_HI, (phys >> 32) as u16);
            put32(root, off + EE_LO, phys as u32);
        }
    }

    fn init_root_dir(&mut self) {
        set_bit(&mut self.ib[0], 1); // inode 2
        self.used_dirs[0] += 1;
        self.inode_gens.insert(2, 1);
        let blk = self.alloc_block_in(0, 0);
        self.dir_blocks.insert(2, vec![blk]);
        self.dir_entries
            .insert(2, vec![(2, 2, b".".to_vec()), (2, 2, b"..".to_vec())]);
        self.inode_links.insert(2, 2);
    }

    fn init_journal(&mut self, group: usize, num_blocks: usize) -> Vec<u64> {
        set_bit(&mut self.ib[0], 7); // inode 8
        let mut blks = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            blks.push(self.alloc_block_in(group, 0));
        }
        // Write valid clean JBD2 v2 superblock at logical block 0.
        let mut jsb = vec![0u8; self.bs];
        jsb[0x00..0x04].copy_from_slice(&0xc03b_3998u32.to_be_bytes()); // h_magic
        jsb[0x04..0x08].copy_from_slice(&4u32.to_be_bytes()); // JBD2_SUPERBLOCK_V2
        jsb[0x0c..0x10].copy_from_slice(&(self.bs as u32).to_be_bytes()); // s_blocksize
        jsb[0x10..0x14].copy_from_slice(&(num_blocks as u32).to_be_bytes()); // s_maxlen
        jsb[0x14..0x18].copy_from_slice(&1u32.to_be_bytes()); // s_first
        jsb[0x18..0x1c].copy_from_slice(&1u32.to_be_bytes()); // s_sequence
        jsb[0x1c..0x20].copy_from_slice(&0u32.to_be_bytes()); // s_start = 0 (clean)
        jsb[0x30..0x40].copy_from_slice(&self.uuid); // s_uuid
        jsb[0x40..0x44].copy_from_slice(&1u32.to_be_bytes()); // s_nr_users = 1
        if self.ext4() {
            jsb[0x28..0x2c].copy_from_slice(&0x10u32.to_be_bytes()); // JBD2_FEATURE_INCOMPAT_CSUM_V3
            jsb[0x50] = 4; // JBD2_CRC32C_CHKSUM
            let sum = kernel_crc32c(u32::MAX, &jsb[..1024]);
            jsb[0xfc..0x100].copy_from_slice(&sum.to_be_bytes());
        }
        self.write_block(blks[0], &jsb);

        let flags = if self.ext4() { 0x80000 } else { 0 };
        let size = (num_blocks * self.bs) as u64;
        let mut meta_blocks = 0u64;
        let mut ino = self.new_raw_inode(0o100600, size, size / 512, 1, 0, flags);
        if self.ext4() {
            // Coalesce contiguous runs for root i_block (supports up to 4 runs).
            let mut runs = Vec::new();
            let mut logical = 0u32;
            let mut i = 0;
            while i < blks.len() {
                let start = blks[i];
                let mut len = 1u16;
                while i + (len as usize) < blks.len()
                    && blks[i + len as usize] == start + u64::from(len)
                {
                    len += 1;
                }
                runs.push((logical, start, len));
                logical += u32::from(len);
                i += len as usize;
            }
            self.set_extents_root(&mut ino, &runs);
        } else {
            let direct = num_blocks.min(12);
            for (slot, &b) in blks[..direct].iter().enumerate() {
                put32(&mut ino, I_BLOCK + slot * 4, b as u32);
            }
            if num_blocks > 12 {
                let ind_cap = self.bs / 4;
                assert!(num_blocks - 12 <= ind_cap);
                let ind_blk = self.alloc_block_in(group, 0);
                let mut ibuf = vec![0u8; self.bs];
                for (i, &b) in blks[12..].iter().enumerate() {
                    put32(&mut ibuf, i * 4, b as u32);
                }
                self.write_block(ind_blk, &ibuf);
                put32(&mut ino, I_BLOCK + 12 * 4, ind_blk as u32);
                meta_blocks = 1;
            }
        }
        put32(
            &mut ino,
            0x1c,
            ((num_blocks as u64 + meta_blocks) * (self.bs as u64 / 512)) as u32,
        );
        self.write_inode(8, &ino);
        blks
    }

    fn add_dir(&mut self, parent: u32, name: &str, group: usize, htree: bool) -> u32 {
        let ino = self.alloc_inode_in(group, true);
        let blk = self.alloc_block_in(group, 0);
        self.dir_blocks.insert(ino, vec![blk]);
        self.dir_entries.insert(
            ino,
            vec![(ino, 2, b".".to_vec()), (parent, 2, b"..".to_vec())],
        );
        self.dir_is_htree.insert(ino, htree);
        self.inode_links.insert(ino, 2);
        self.dir_entries
            .get_mut(&parent)
            .unwrap()
            .push((ino, 2, name.as_bytes().to_vec()));
        *self.inode_links.get_mut(&parent).unwrap() += 1;
        ino
    }

    fn add_file_extents(
        &mut self,
        parent: u32,
        name: &str,
        ino_group: usize,
        runs_blks: &[Vec<u64>],
        data: &[u8],
        xattr_in_group: Option<usize>,
    ) -> u32 {
        let ino = self.alloc_inode_in(ino_group, false);
        let generation = self.inode_gens[&ino];
        let mut runs = Vec::new();
        let mut logical = 0u32;
        let mut cursor = 0usize;
        let mut total_blks = 0u64;
        for run in runs_blks {
            for &b in run {
                let mut buf = vec![0u8; self.bs];
                let take = self.bs.min(data.len().saturating_sub(cursor));
                if take > 0 {
                    buf[..take].copy_from_slice(&data[cursor..cursor + take]);
                }
                self.write_block(b, &buf);
                cursor += take;
            }
            runs.push((logical, run[0], run.len() as u16));
            logical += run.len() as u32;
            total_blks += run.len() as u64;
        }

        let mut flags = 0x80000u32;
        let mut xattr_blk = 0u64;
        if let Some(xg) = xattr_in_group {
            xattr_blk = self.alloc_block_in(xg, 0);
            let mut xb = vec![0u8; self.bs];
            put32(&mut xb, 0x00, 0xea02_0000); // h_magic
            put32(&mut xb, 0x04, 1); // h_refcount
            put32(&mut xb, 0x08, 1); // h_blocks
            // Entry: user.tag = "ok"
            let eoff = 0x20;
            xb[eoff] = 3; // e_name_len ("tag")
            xb[eoff + 1] = 1; // e_name_index (EXT4_XATTR_INDEX_USER)
            let voff = self.bs - 4;
            let name = b"tag";
            let val = b"ok";
            let mut e_hash = 0u32;
            for &ch in name {
                e_hash = (e_hash << 5) ^ (e_hash >> 27) ^ u32::from(ch);
            }
            for chunk in val.chunks(4) {
                let mut w = [0u8; 4];
                w[..chunk.len()].copy_from_slice(chunk);
                e_hash = (e_hash << 16) ^ (e_hash >> 16) ^ u32::from_le_bytes(w);
            }
            put32(&mut xb, 0x0c, e_hash); // h_hash
            put16(&mut xb, eoff + 2, voff as u16); // e_value_offs
            put32(&mut xb, eoff + 8, val.len() as u32); // e_value_size
            put32(&mut xb, eoff + 12, e_hash); // e_hash
            xb[eoff + 16..eoff + 19].copy_from_slice(name);
            xb[voff..voff + 2].copy_from_slice(val);
            if self.ext4() {
                crc32c_xattr_block(self.seed, xattr_blk, &mut xb);
            }
            self.write_block(xattr_blk, &xb);
            total_blks += 1;
        }

        let mut meta_blks = 0u64;
        let mut raw = self.new_raw_inode(
            0o100644,
            data.len() as u64,
            total_blks * (self.bs as u64 / 512),
            1,
            generation,
            flags,
        );
        if runs.len() <= 4 {
            self.set_extents_root(&mut raw, &runs);
        } else {
            // Put leaf block in the last run's group (tests depth-1 external extent block relocation!).
            let leaf_grp = (runs.last().unwrap().1 as usize - self.first_data) / self.bpg;
            let leaf_blk = self.alloc_block_in(leaf_grp, 0);
            meta_blks += 1;
            let mut lb = vec![0u8; self.bs];
            let cap = (self.bs - EH_BYTES - 4) / EXTENT_BYTES;
            put16(&mut lb, EH_MAGIC, 0xf30a);
            put16(&mut lb, EH_ENTRIES, runs.len() as u16);
            put16(&mut lb, EH_MAX, cap as u16);
            put16(&mut lb, EH_DEPTH, 0);
            for (i, &(log, phys, len)) in runs.iter().enumerate() {
                let off = EH_BYTES + i * EXTENT_BYTES;
                put32(&mut lb, off + EE_LOGICAL, log);
                put16(&mut lb, off + EE_LEN, len);
                put16(&mut lb, off + EE_HI, (phys >> 32) as u16);
                put32(&mut lb, off + EE_LO, phys as u32);
            }
            if self.ext4() {
                crc32c_ext_block(self.seed, ino, generation, &mut lb);
            }
            self.write_block(leaf_blk, &lb);
            let root = &mut raw[I_BLOCK..I_BLOCK + 60];
            put16(root, EH_MAGIC, 0xf30a);
            put16(root, EH_ENTRIES, 1);
            put16(root, EH_MAX, 4);
            put16(root, EH_DEPTH, 1);
            put32(root, EH_BYTES + EE_LOGICAL, 0);
            put32(root, EH_BYTES + EI_LO, leaf_blk as u32);
            put16(root, EH_BYTES + EI_HI, (leaf_blk >> 32) as u16);
            flags |= 0;
            put32(&mut raw, I_FLAGS, flags);
            put32(
                &mut raw,
                0x1c,
                ((total_blks + meta_blks) * (self.bs as u64 / 512)) as u32,
            );
        }
        if xattr_blk != 0 {
            put32(&mut raw, 0x68, xattr_blk as u32);
            put16(&mut raw, 0x76, (xattr_blk >> 32) as u16);
        }
        self.write_inode(ino, &raw);
        self.inode_links.insert(ino, 1);
        self.dir_entries
            .get_mut(&parent)
            .unwrap()
            .push((ino, 1, name.as_bytes().to_vec()));
        ino
    }

    fn add_hardlink(&mut self, parent: u32, name: &str, target_ino: u32) {
        self.dir_entries
            .get_mut(&parent)
            .unwrap()
            .push((target_ino, 1, name.as_bytes().to_vec()));
        let new_links = {
            let l = self.inode_links.get_mut(&target_ino).unwrap();
            *l += 1;
            *l
        };
        let idx = (target_ino - 1) as usize;
        let g = idx / self.ipg;
        let local = idx % self.ipg;
        let off = self.meta_layout[g].2 * self.bs + local * self.inode_size;
        let mut raw = self.img[off..off + self.inode_size].to_vec();
        put16(&mut raw, I_LINKS, new_links);
        self.write_inode(target_ino, &raw);
    }

    fn add_file_indirect(
        &mut self,
        parent: u32,
        name: &str,
        tail_group: usize,
        num_blocks: usize,
        data: &[u8],
    ) -> u32 {
        assert!(num_blocks > 12 && num_blocks <= 12 + self.bs / 4);
        let ino = self.alloc_inode_in(tail_group, false);
        let generation = self.inode_gens[&ino];
        let mut blks = Vec::new();
        for i in 0..num_blocks {
            let g = if i < 12 { 0 } else { tail_group };
            let b = self.alloc_block_in(g, 0);
            let mut buf = vec![0u8; self.bs];
            let start = i * self.bs;
            let take = self.bs.min(data.len().saturating_sub(start));
            if take > 0 {
                buf[..take].copy_from_slice(&data[start..start + take]);
            }
            self.write_block(b, &buf);
            blks.push(b);
        }
        let ind_blk = self.alloc_block_in(tail_group, 0);
        let mut ibuf = vec![0u8; self.bs];
        for (i, &b) in blks[12..].iter().enumerate() {
            put32(&mut ibuf, i * 4, b as u32);
        }
        self.write_block(ind_blk, &ibuf);

        let total_blks = (num_blocks + 1) as u64;
        let mut raw = self.new_raw_inode(
            0o100644,
            data.len() as u64,
            total_blks * (self.bs as u64 / 512),
            1,
            generation,
            0,
        );
        for (i, &b) in blks[..12].iter().enumerate() {
            put32(&mut raw, I_BLOCK + i * 4, b as u32);
        }
        put32(&mut raw, I_BLOCK + 12 * 4, ind_blk as u32);
        self.write_inode(ino, &raw);
        self.inode_links.insert(ino, 1);
        self.dir_entries
            .get_mut(&parent)
            .unwrap()
            .push((ino, 1, name.as_bytes().to_vec()));
        ino
    }

    fn flush_dirs(&mut self) {
        let dir_inos: Vec<u32> = self.dir_entries.keys().copied().collect();
        for dino in dir_inos {
            let generation = self.inode_gens[&dino];
            let links = self.inode_links[&dino];
            let entries = self.dir_entries[&dino].clone();
            let htree = self.dir_is_htree.get(&dino).copied().unwrap_or(false);
            let mut blks = self.dir_blocks[&dino].clone();
            let flags = if self.ext4() { 0x80000 } else { 0 } | if htree { 0x1000 } else { 0 };

            if htree {
                // Build a valid 2-block htree directory (block 0 = dx_root, block 1 = leaf dirents).
                let grp = (blks[0] as usize - self.first_data) / self.bpg;
                let leaf_blk = self.alloc_block_in(grp, 0);
                blks.push(leaf_blk);
                let mut root_blk = vec![0u8; self.bs];
                // dot
                put32(&mut root_blk, 0, dino);
                put16(&mut root_blk, 4, 12);
                root_blk[6] = 1;
                root_blk[7] = 2;
                root_blk[8] = b'.';
                // dotdot
                let parent_ino = entries[1].0;
                put32(&mut root_blk, 12, parent_ino);
                put16(&mut root_blk, 16, (self.bs - 12) as u16);
                root_blk[18] = 2;
                root_blk[19] = 2;
                root_blk[20..22].copy_from_slice(b"..");
                // dx_root_info sits at offset 24..32: reserved_zero(4), hash_version(1), info_length(1), indirect_levels(1), unused(1).
                root_blk[28] = 1; // half_md4
                root_blk[29] = 8; // info_length
                let limit = ((self.bs - 0x20 - if self.ext4() { 8 } else { 0 }) / 8) as u16;
                put16(&mut root_blk, 0x20, limit);
                put16(&mut root_blk, 0x22, 1); // count = 1
                put32(&mut root_blk, 0x24, 1); // block 1
                if self.ext4() {
                    crc32c_dx_block(self.seed, dino, generation, true, &mut root_blk);
                }
                self.write_block(blks[0], &root_blk);

                let mut leaf = vec![0u8; self.bs];
                let usable = self.bs - if self.ext4() { 12 } else { 0 };
                let leaf_entries: Vec<_> = entries.into_iter().skip(2).collect();
                let mut pos = 0;
                for (i, (cino, ftype, name)) in leaf_entries.iter().enumerate() {
                    let is_last = i + 1 == leaf_entries.len();
                    let min_len = (DE_NAME + name.len()).next_multiple_of(4);
                    let rec_len = if is_last { usable - pos } else { min_len };
                    put32(&mut leaf, pos, *cino);
                    put16(&mut leaf, pos + 4, rec_len as u16);
                    leaf[pos + 6] = name.len() as u8;
                    leaf[pos + 7] = *ftype;
                    leaf[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
                    pos += rec_len;
                }
                if leaf_entries.is_empty() {
                    put16(&mut leaf, 4, usable as u16);
                }
                if self.ext4() {
                    crc32c_dirblock(self.seed, dino, generation, &mut leaf);
                }
                self.write_block(leaf_blk, &leaf);
            } else {
                let mut dbuf = vec![0u8; self.bs];
                let usable = self.bs - if self.ext4() { 12 } else { 0 };
                let mut pos = 0usize;
                for (i, (cino, ftype, name)) in entries.iter().enumerate() {
                    let is_last = i + 1 == entries.len();
                    let min_len = (DE_NAME + name.len()).next_multiple_of(4);
                    let rec_len = if is_last { usable - pos } else { min_len };
                    assert!(pos + min_len <= usable);
                    put32(&mut dbuf, pos, *cino);
                    put16(&mut dbuf, pos + 4, rec_len as u16);
                    dbuf[pos + 6] = name.len() as u8;
                    dbuf[pos + 7] = *ftype;
                    dbuf[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
                    pos += rec_len;
                }
                if self.ext4() {
                    crc32c_dirblock(self.seed, dino, generation, &mut dbuf);
                }
                self.write_block(blks[0], &dbuf);
            }

            let size = (blks.len() * self.bs) as u64;
            let mut raw = self.new_raw_inode(0o040755, size, size / 512, links, generation, flags);
            if self.ext4() {
                let mut runs = Vec::new();
                for (i, &pblk) in blks.iter().enumerate() {
                    runs.push((i as u32, pblk, 1u16));
                }
                self.set_extents_root(&mut raw, &runs);
            } else {
                for (i, &b) in blks.iter().enumerate() {
                    put32(&mut raw, I_BLOCK + i * 4, b as u32);
                }
            }
            self.write_inode(dino, &raw);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.flush_dirs();
        let sparse = self.ro_compat & 1 != 0;
        let mut total_free_blocks = 0u64;
        let mut total_free_inodes = 0u32;
        let mut gdt = vec![0u8; self.gdt_blks * self.bs];

        for g in 0..self.groups {
            let base = self.first_data + g * self.bpg;
            let grp_len = (self.total_blocks - base).min(self.bpg);
            let free_b = (0..grp_len).filter(|&b| !get_bit(&self.bb[g], b)).count() as u32;
            let mut free_i = 0u32;
            let mut highest_used = None;
            for l in 0..self.ipg {
                if get_bit(&self.ib[g], l) {
                    highest_used = Some(l as u32);
                } else {
                    free_i += 1;
                }
            }
            let unused_i = match highest_used {
                Some(h) => self.ipg as u32 - (h + 1),
                None => self.ipg as u32,
            };
            total_free_blocks += u64::from(free_b);
            total_free_inodes += free_i;

            let (bb_blk, ib_blk, it_blk) = self.meta_layout[g];
            let bb_copy = self.bb[g].clone();
            let ib_copy = self.ib[g].clone();
            self.write_block(bb_blk as u64, &bb_copy);
            self.write_block(ib_blk as u64, &ib_copy);

            let gd = &mut gdt[g * self.desc_size..(g + 1) * self.desc_size];
            put32(gd, BG_BLOCK_BITMAP, bb_blk as u32);
            put32(gd, BG_INODE_BITMAP, ib_blk as u32);
            put32(gd, BG_INODE_TABLE, it_blk as u32);
            put16(gd, 0x0c, free_b as u16);
            put16(gd, 0x0e, free_i as u16);
            put16(gd, 0x10, self.used_dirs[g] as u16);
            if self.ext4() {
                put16(gd, 0x12, 0x4); // INODE_ZEROED
                put16(gd, 0x1c, unused_i as u16);
                let bb_sum = kernel_crc32c(self.seed, &self.bb[g][..self.bpg.div_ceil(8)]);
                let ib_sum = kernel_crc32c(self.seed, &self.ib[g][..self.ipg.div_ceil(8)]);
                put16(gd, 0x18, bb_sum as u16);
                put16(gd, 0x38, (bb_sum >> 16) as u16);
                put16(gd, 0x1a, ib_sum as u16);
                put16(gd, 0x3a, (ib_sum >> 16) as u16);
                crc32c_gd(self.seed, g as u32, gd);
            }
        }

        // Write primary + backup GDTs and superblocks.
        let mut base_sb = [0u8; SUPER_SIZE];
        put32(&mut base_sb, INODES, (self.groups * self.ipg) as u32);
        put32(&mut base_sb, BLOCKS_LO, self.total_blocks as u32);
        put32(&mut base_sb, 0x08, 0); // r_blocks = 0
        put32(&mut base_sb, 0x0c, total_free_blocks as u32);
        put32(&mut base_sb, 0x10, total_free_inodes);
        put32(&mut base_sb, FIRST_DATA, self.first_data as u32);
        put32(
            &mut base_sb,
            LOG_BLOCK_SIZE,
            (self.bs / 1024).trailing_zeros(),
        );
        put32(
            &mut base_sb,
            LOG_CLUSTER_SIZE,
            (self.bs / 1024).trailing_zeros(),
        );
        put32(&mut base_sb, BLOCKS_PER_GROUP, self.bpg as u32);
        put32(&mut base_sb, 0x24, self.bpg as u32); // clusters_per_group
        put32(&mut base_sb, INODES_PER_GROUP, self.ipg as u32);
        put16(&mut base_sb, MAGIC, 0xef53);
        put16(&mut base_sb, STATE, 1); // EXT4_VALID_FS
        put16(&mut base_sb, ERRORS, 1);
        put32(&mut base_sb, REVISION, 1);
        put32(&mut base_sb, 0x54, 11); // first_ino
        put16(&mut base_sb, INODE_SIZE, self.inode_size as u16);
        put32(&mut base_sb, COMPAT, self.compat);
        put32(&mut base_sb, INCOMPAT, self.incompat);
        put32(&mut base_sb, RO_COMPAT, self.ro_compat);
        base_sb[UUID..UUID + 16].copy_from_slice(&self.uuid);
        put16(&mut base_sb, 0xce, self.reserved_gdt as u16);
        if self.compat & 0x4 != 0 {
            put32(&mut base_sb, JOURNAL_INO, 8);
        }
        if self.ext4() {
            put16(&mut base_sb, DESC_SIZE, self.desc_size as u16);
            base_sb[0x175] = 1; // CRC32C
        }

        for g in 0..self.groups {
            if !has_backup(g as u64, sparse) {
                continue;
            }
            let base = self.first_data + g * self.bpg;
            let mut sb = base_sb;
            put16(&mut sb, BLOCK_GROUP_NR, g as u16);
            if self.ext4() {
                crc32c_sb(&mut sb);
            }
            let sb_off = if g == 0 {
                SUPER_OFFSET as usize
            } else {
                base * self.bs
            };
            self.img[sb_off..sb_off + SUPER_SIZE].copy_from_slice(&sb);
            let gdt_off = (base + 1) * self.bs;
            self.img[gdt_off..gdt_off + gdt.len()].copy_from_slice(&gdt);
        }
        let _ = self.itable_blks;
        self.img
    }
}

fn write_at_offset(path: &Path, offset: u64, fs_img: &[u8], tail_guard: usize) {
    let mut disk = vec![0xa5u8; offset as usize + fs_img.len() + tail_guard];
    disk[offset as usize..offset as usize + fs_img.len()].copy_from_slice(fs_img);
    std::fs::write(path, disk).unwrap();
}

fn pattern_bytes(len: usize, tag: u8) -> Vec<u8> {
    (0..len)
        .map(|i| tag.wrapping_mul(37).wrapping_add((i % 251) as u8))
        .collect()
}

fn decompress_fixture(rel: &str) -> Vec<u8> {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    let packed = std::fs::read(full).unwrap();
    let mut dec = ruzstd::decoding::StreamingDecoder::new(packed.as_slice()).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

fn fixture_expected_hashes(rel: &str) -> Vec<(String, String, u64)> {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(full).unwrap()).unwrap();
    json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_owned(),
                f["sha256"].as_str().unwrap().to_owned(),
                f["size"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn ext4_tail_shrink_relocates_data_straddling_extents_inodes_subdirs_hardlink_xattr_at_offset() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("disk.img");
    let offset = 1024 * 1024u64; // 1 MiB partition offset
    let tail_guard = 64 * 1024;
    let bs = 4096usize;
    let bpg = 2048usize;
    let ipg = 64usize;
    let groups = 4usize;
    let orig_len = (groups * bpg * bs) as u64;
    let target_len = (2 * bpg * bs) as u64; // shrink 4 groups -> 2 groups

    let mut b = ExtBuilder::new(bs, bpg, ipg, groups * bpg, 256, true, true, 0);
    b.init_root_dir();
    b.init_journal(0, 1024);

    let mut expected: BTreeMap<String, String> = BTreeMap::new();

    // 1. Surviving file in group 0.
    let surv_data = pattern_bytes(bs * 2 + 123, 1);
    let s1 = b.alloc_block_in(0, 0);
    let s2 = b.alloc_block_in(0, 0);
    let s3 = b.alloc_block_in(0, 0);
    b.add_file_extents(2, "survive.txt", 0, &[vec![s1, s2, s3]], &surv_data, None);
    expected.insert("/survive.txt".into(), sha256_hex(&surv_data));

    // 2. Straddling fragmented extent file: extents in group 0, group 1, AND tail group 3!
    // Also allocate checkerboard free blocks in group 1 so tail blocks split into > 4 extents,
    // forcing extent tree promotion to depth >= 1!
    let mut g0_run = Vec::new();
    for _ in 0..2 {
        g0_run.push(b.alloc_block_in(0, 0));
    }
    let g1_run = vec![b.alloc_block_in(1, 0), b.alloc_block_in(1, 0)];
    let tail_run = vec![
        b.alloc_block_in(3, 0),
        b.alloc_block_in(3, 0),
        b.alloc_block_in(3, 0),
        b.alloc_block_in(3, 0),
        b.alloc_block_in(3, 0),
    ];
    let straddle_data = pattern_bytes(bs * 9 - 77, 2);
    b.add_file_extents(
        2,
        "straddle.bin",
        0,
        &[g0_run, g1_run, tail_run],
        &straddle_data,
        None,
    );
    expected.insert("/straddle.bin".into(), sha256_hex(&straddle_data));

    // 3. Explicit depth-1 extent tree file whose external leaf block sits in tail group 3!
    let mut deep_runs = Vec::new();
    let mut gap_g1 = Vec::new();
    let mut gap_g3 = Vec::new();
    for k in 0..6 {
        let g = if k < 3 { 1 } else { 3 };
        let blk = b.alloc_block_in(g, 0);
        if k < 5 {
            let gb = b.alloc_block_in(g, 0); // separate runs owned by /spacer.bin so bitmap stays clean
            if g == 1 {
                gap_g1.push(gb);
            } else {
                gap_g3.push(gb);
            }
        }
        deep_runs.push(vec![blk]);
    }
    let spacer_runs: Vec<Vec<u64>> = gap_g1
        .into_iter()
        .chain(gap_g3)
        .map(|blk| vec![blk])
        .collect();
    let spacer_data = pattern_bytes(spacer_runs.len() * bs, 19);
    b.add_file_extents(2, "spacer.bin", 0, &spacer_runs, &spacer_data, None);
    expected.insert("/spacer.bin".into(), sha256_hex(&spacer_data));
    let deep_data = pattern_bytes(bs * 6 - 11, 3);
    b.add_file_extents(2, "depth1.bin", 0, &deep_runs, &deep_data, None);
    expected.insert("/depth1.bin".into(), sha256_hex(&deep_data));

    // 4. Tail-group directory + nested subdirectory + files inside (all in tail group 3!).
    let tail_dir = b.add_dir(2, "tail_dir", 3, false);
    let td_b = b.alloc_block_in(3, 0);
    let nested_data = pattern_bytes(3000, 4);
    b.add_file_extents(tail_dir, "nested.bin", 3, &[vec![td_b]], &nested_data, None);
    expected.insert("/tail_dir/nested.bin".into(), sha256_hex(&nested_data));

    let deep_sub = b.add_dir(tail_dir, "deep_sub", 3, false);
    let ds_b = b.alloc_block_in(3, 0);
    let leaf_data = pattern_bytes(450, 5);
    b.add_file_extents(deep_sub, "leaf.txt", 3, &[vec![ds_b]], &leaf_data, None);
    expected.insert("/tail_dir/deep_sub/leaf.txt".into(), sha256_hex(&leaf_data));

    // 5. Tail-group inode with HARD LINK from root dir (group 0) AND external xattr in tail group 3!
    let hl_b = b.alloc_block_in(3, 0);
    let hl_data = pattern_bytes(bs - 99, 6);
    let hl_ino = b.add_file_extents(
        tail_dir,
        "tail_hl_a.bin",
        3,
        &[vec![hl_b]],
        &hl_data,
        Some(3),
    );
    b.add_hardlink(2, "hl_b.bin", hl_ino);
    expected.insert("/tail_dir/tail_hl_a.bin".into(), sha256_hex(&hl_data));
    expected.insert("/hl_b.bin".into(), sha256_hex(&hl_data));

    // 6. Tail-group htree directory (verifies dx_tail checksum recomputation on relocation!).
    let htree_dir = b.add_dir(2, "htree_tail", 3, true);
    let ht_b = b.alloc_block_in(3, 0);
    let ht_data = pattern_bytes(777, 7);
    b.add_file_extents(htree_dir, "item.dat", 3, &[vec![ht_b]], &ht_data, None);
    expected.insert("/htree_tail/item.dat".into(), sha256_hex(&ht_data));

    let fs_img = b.finish();
    write_at_offset(&img_path, offset, &fs_img, tail_guard);
    assert_e2fsck_ok(&img_path, offset, orig_len, "ext4 before shrink");

    // Verify plan_ext writes 0 bytes and reports tail relocations.
    let before_hash = file_sha256(&img_path);
    let plan = plan_ext(&img_path, offset, orig_len, target_len).unwrap();
    assert_eq!(plan.filesystem, "ext4");
    assert_eq!(plan.direction, "shrink");
    assert!(plan.relocated_units > 0, "expected tail blocks relocated");
    assert!(
        plan.relocated_inodes >= 5,
        "expected tail inodes relocated: {plan:?}"
    );
    assert!(!plan.affected_files.is_empty());
    assert_eq!(
        file_sha256(&img_path),
        before_hash,
        "plan_ext must write 0 bytes"
    );

    // Execute apply_ext and check guard bytes untouched.
    let applied = apply_ext(&img_path, offset, orig_len, target_len).unwrap();
    assert_eq!(applied.relocated_units, plan.relocated_units);
    assert_eq!(applied.relocated_inodes, plan.relocated_inodes);

    let full = std::fs::read(&img_path).unwrap();
    assert!(full[..offset as usize].iter().all(|&b| b == 0xa5));
    assert!(
        full[offset as usize + orig_len as usize..]
            .iter()
            .all(|&b| b == 0xa5)
    );

    // Check shrunk superblock, live tree SHA-256, hardlink sharing, and inode/block bounds.
    let sb = read_super(&img_path, offset, target_len);
    assert_eq!(sb.block_count, (2 * bpg) as u64);
    assert_eq!(sb.inodes, (2 * ipg) as u32);
    let live_map = read_live_map(&img_path, offset, target_len);
    for (p, exp_hash) in &expected {
        let (ino, got_hash, _) = live_map.get(p).unwrap_or_else(|| panic!("missing {p}"));
        assert_eq!(got_hash, exp_hash, "SHA-256 mismatch for {p}");
        assert!(
            *ino <= sb.inodes,
            "inode {ino} for {p} exceeds {}",
            sb.inodes
        );
    }
    // Verify no live file retains any physical block >= new_block_count.
    let meta = img_path.metadata().unwrap();
    let mut reader = BlockReader::open(&img_path, &meta).unwrap();
    reader.narrow(offset, target_len).unwrap();
    let mut vol = crate::fs_ext::volume::Volume::new(&mut reader, &sb).unwrap();
    for (p, (ino, _, sz)) in &live_map {
        let raw_ino = vol.inode(*ino).unwrap();
        let flags = u32::from_le_bytes(raw_ino[I_FLAGS..I_FLAGS + 4].try_into().unwrap());
        let runs = crate::fs_ext::mapping::runs(&mut vol, &raw_ino, *sz, flags).unwrap();
        for r in runs {
            assert!(
                r.physical + r.length <= sb.block_count,
                "{p} retains tail block range {}..{}",
                r.physical,
                r.physical + r.length
            );
        }
    }
    let hl_a = &live_map["/tail_dir/tail_hl_a.bin"];
    let hl_b = &live_map["/hl_b.bin"];
    assert_eq!(hl_a.0, hl_b.0, "hard links must still share the same inode");
    assert_eq!(hl_a.1, hl_b.1);

    // CRITICAL: real /sbin/e2fsck -fn must exit 0 with zero errors!
    assert_e2fsck_ok(&img_path, offset, target_len, "ext4 after tail shrink");
}

#[test]
fn ext4_shrink_splits_tail_extent_into_depth1_tree_and_noop_writes_zero() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("split.img");
    let bs = 4096usize;
    let bpg = 2048usize;
    let ipg = 64usize;
    let orig_len = (2 * bpg * bs) as u64;
    let target_len = (bpg * bs) as u64;

    // Fill group 0 leaving only isolated single-block holes (checkerboard) so a contiguous 6-block
    // tail extent must split into 6 separate extents, promoting depth 0 -> depth 1!
    let mut b = ExtBuilder::new(bs, bpg, ipg, 2 * bpg, 256, true, true, 0);
    b.init_root_dir();
    b.init_journal(0, 1024);
    let mut filler_runs = Vec::new();
    let mut run_start = Vec::new();
    let mut skip_count = 0usize;
    let mut free_cursor = 0usize;
    let mut kept_holes = Vec::new();
    while let Some(rel) = (free_cursor..bpg).find(|&r| !get_bit(&b.bb[0], r)) {
        free_cursor = rel + 1;
        if skip_count < 8 && (rel % 2 == 1) {
            kept_holes.push(rel);
            skip_count += 1;
            if !run_start.is_empty() {
                filler_runs.push(std::mem::take(&mut run_start));
            }
            continue;
        }
        set_bit(&mut b.bb[0], rel);
        run_start.push((b.first_data + rel) as u64);
    }
    if !run_start.is_empty() {
        filler_runs.push(run_start);
    }
    // Keep filler to <= 4 runs? Just put filler into a single indirect file or depth-1 extent file!
    // Easiest: give /filler.bin its runs using a single leaf block in group 0 (take 1 hole for it).
    let filler_leaf_blk = (b.first_data + kept_holes.pop().unwrap()) as u64;
    set_bit(&mut b.bb[0], filler_leaf_blk as usize - b.first_data);
    let filler_ino = b.alloc_inode_in(0, false);
    let filler_gen = b.inode_gens[&filler_ino];
    let mut fl_buf = vec![0u8; bs];
    let cap = (bs - EH_BYTES - 4) / EXTENT_BYTES;
    put16(&mut fl_buf, EH_MAGIC, 0xf30a);
    put16(&mut fl_buf, EH_ENTRIES, filler_runs.len() as u16);
    put16(&mut fl_buf, EH_MAX, cap as u16);
    put16(&mut fl_buf, EH_DEPTH, 0);
    let mut fl_log = 0u32;
    let mut fl_blks = 0u64;
    for (i, run) in filler_runs.iter().enumerate() {
        let off = EH_BYTES + i * EXTENT_BYTES;
        put32(&mut fl_buf, off + EE_LOGICAL, fl_log);
        put16(&mut fl_buf, off + EE_LEN, run.len() as u16);
        put16(&mut fl_buf, off + EE_HI, (run[0] >> 32) as u16);
        put32(&mut fl_buf, off + EE_LO, run[0] as u32);
        fl_log += run.len() as u32;
        fl_blks += run.len() as u64;
    }
    crc32c_ext_block(b.seed, filler_ino, filler_gen, &mut fl_buf);
    b.write_block(filler_leaf_blk, &fl_buf);
    let mut f_raw = b.new_raw_inode(
        0o100644,
        fl_blks * bs as u64,
        (fl_blks + 1) * (bs as u64 / 512),
        1,
        filler_gen,
        0x80000,
    );
    let root = &mut f_raw[I_BLOCK..I_BLOCK + 60];
    put16(root, EH_MAGIC, 0xf30a);
    put16(root, EH_ENTRIES, 1);
    put16(root, EH_MAX, 4);
    put16(root, EH_DEPTH, 1);
    put32(root, EH_BYTES + EE_LOGICAL, 0);
    put32(root, EH_BYTES + EI_LO, filler_leaf_blk as u32);
    put16(root, EH_BYTES + EI_HI, (filler_leaf_blk >> 32) as u16);
    b.write_inode(filler_ino, &f_raw);
    b.inode_links.insert(filler_ino, 1);
    b.dir_entries
        .get_mut(&2)
        .unwrap()
        .push((filler_ino, 1, b"filler.bin".to_vec()));

    // Now group 0 has exactly 7 isolated single-block holes! Place a contiguous 6-block file in group 1.
    let tail_blks: Vec<u64> = (0..6).map(|_| b.alloc_block_in(1, 0)).collect();
    let split_data = pattern_bytes(6 * bs - 5, 42);
    b.add_file_extents(2, "split.bin", 0, &[tail_blks], &split_data, None);

    std::fs::write(&img_path, b.finish()).unwrap();
    assert_e2fsck_ok(&img_path, 0, orig_len, "split before shrink");

    // Check noop resize writes 0 bytes.
    let h0 = file_sha256(&img_path);
    let noop = apply_ext(&img_path, 0, orig_len, orig_len).unwrap();
    assert_eq!(noop.direction, "noop");
    assert_eq!(file_sha256(&img_path), h0);

    // Shrink 2 -> 1 group: forces 6-block contiguous tail extent into 6 scattered holes (depth 0 -> 1!).
    let plan = apply_ext(&img_path, 0, orig_len, target_len).unwrap();
    assert_eq!(plan.relocated_units, 6);
    let live_map = read_live_map(&img_path, 0, target_len);
    assert_eq!(live_map["/split.bin"].1, sha256_hex(&split_data));
    // Verify split.bin really was promoted to depth 1!
    let sb = read_super(&img_path, 0, target_len);
    let meta = img_path.metadata().unwrap();
    let mut reader = BlockReader::open(&img_path, &meta).unwrap();
    reader.narrow(0, target_len).unwrap();
    let mut vol = crate::fs_ext::volume::Volume::new(&mut reader, &sb).unwrap();
    let raw_split = vol.inode(live_map["/split.bin"].0).unwrap();
    let depth = u16::from_le_bytes(
        raw_split[I_BLOCK + EH_DEPTH..I_BLOCK + EH_DEPTH + 2]
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        depth, 1,
        "split.bin should have been promoted to extent depth 1"
    );
    assert_e2fsck_ok(&img_path, 0, target_len, "split after depth 0->1 shrink");
}

#[test]
fn ext4_grow_extends_partial_last_group_and_appends_new_groups() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("grow.img");
    let bs = 4096usize;
    let bpg = 2048usize;
    let ipg = 64usize;
    // Start with 1.5 groups (3072 blocks) and grow to 4 full groups (8192 blocks).
    let init_blocks = bpg + bpg / 2;
    let target_blocks = 4 * bpg;
    let init_len = (init_blocks * bs) as u64;
    let target_len = (target_blocks * bs) as u64;

    let mut b = ExtBuilder::new(bs, bpg, ipg, init_blocks, 256, true, true, 0);
    b.init_root_dir();
    b.init_journal(0, 1024);
    let d1 = pattern_bytes(bs * 2 + 5, 11);
    let f1 = [
        b.alloc_block_in(0, 0),
        b.alloc_block_in(0, 0),
        b.alloc_block_in(0, 0),
    ];
    b.add_file_extents(2, "keep.bin", 0, &[f1.to_vec()], &d1, None);
    let fs_img = b.finish();
    std::fs::write(&img_path, &fs_img).unwrap();
    assert_e2fsck_ok(&img_path, 0, init_len, "ext4 before grow");

    let before_hash = file_sha256(&img_path);
    let plan = plan_ext(&img_path, 0, init_len, target_len).unwrap();
    assert_eq!(plan.direction, "grow");
    assert_eq!(file_sha256(&img_path), before_hash);

    apply_ext(&img_path, 0, init_len, target_len).unwrap();
    let sb = read_super(&img_path, 0, target_len);
    assert_eq!(sb.block_count, target_blocks as u64);
    assert_eq!(sb.groups, 4);
    assert_eq!(sb.inodes, (4 * ipg) as u32);
    let live_map = read_live_map(&img_path, 0, target_len);
    assert_eq!(live_map["/keep.bin"].1, sha256_hex(&d1));
    assert_e2fsck_ok(&img_path, 0, target_len, "ext4 after grow");
}

#[test]
fn ext2_and_ext3_classic_indirect_tail_shrink_and_grow() {
    for with_journal in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let img_path = dir.path().join("classic.img");
        let bs = if with_journal { 4096usize } else { 1024usize };
        let bpg = if with_journal { 2048usize } else { 128usize };
        let ipg = 32usize;
        let init_blocks = 4 * bpg;
        let shrink_blocks = 2 * bpg;
        let grow_blocks = 3 * bpg;

        let mut b = ExtBuilder::new(bs, bpg, ipg, init_blocks, 128, false, with_journal, 0);
        b.init_root_dir();
        if with_journal {
            b.init_journal(0, 1024);
        }
        // Classic indirect file with direct blocks in group 0 and indirect + data blocks in tail group 3!
        let ind_data = pattern_bytes(bs * 18 + 33, 21);
        let ind_ino = b.add_file_indirect(2, "indirect.bin", 3, 19, &ind_data);
        b.add_hardlink(2, "indirect_hl.bin", ind_ino);

        let fs_img = b.finish();
        std::fs::write(&img_path, &fs_img).unwrap();
        let tag = if with_journal { "ext3" } else { "ext2" };
        assert_e2fsck_ok(
            &img_path,
            0,
            (init_blocks * bs) as u64,
            &format!("{tag} before"),
        );

        let plan = plan_ext(
            &img_path,
            0,
            (init_blocks * bs) as u64,
            (shrink_blocks * bs) as u64,
        )
        .unwrap();
        assert_eq!(plan.filesystem, tag);
        assert_eq!(plan.direction, "shrink");
        assert!(plan.relocated_units >= 8);
        assert!(plan.relocated_inodes >= 1);

        apply_ext(
            &img_path,
            0,
            (init_blocks * bs) as u64,
            (shrink_blocks * bs) as u64,
        )
        .unwrap();
        let live_shrunk = read_live_map(&img_path, 0, (shrink_blocks * bs) as u64);
        assert_eq!(live_shrunk["/indirect.bin"].1, sha256_hex(&ind_data));
        assert_eq!(
            live_shrunk["/indirect_hl.bin"].0,
            live_shrunk["/indirect.bin"].0
        );
        assert_e2fsck_ok(
            &img_path,
            0,
            (shrink_blocks * bs) as u64,
            &format!("{tag} shrunk"),
        );

        // Grow back to 3 groups.
        apply_ext(
            &img_path,
            0,
            (shrink_blocks * bs) as u64,
            (grow_blocks * bs) as u64,
        )
        .unwrap();
        let live_grown = read_live_map(&img_path, 0, (grow_blocks * bs) as u64);
        assert_eq!(live_grown["/indirect.bin"].1, sha256_hex(&ind_data));
        assert_e2fsck_ok(
            &img_path,
            0,
            (grow_blocks * bs) as u64,
            &format!("{tag} grown"),
        );
    }
}

#[test]
fn real_kernel_fixture_f1_shrink_and_grow_pass_e2fsck() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("f1.img");
    let raw = decompress_fixture("tests/fixtures/images/F1/before.img.zst");
    let expected = fixture_expected_hashes("tests/fixtures/images/F1/expected.json");
    let orig_len = raw.len() as u64; // 64 MiB (16384 * 4096)
    let shrunk_len = 32 * 1024 * 1024u64; // 32 MiB (partial group 0)
    let grown_len = 160 * 1024 * 1024u64; // 160 MiB (extends group 0 to 128 MiB + adds group 1!)
    std::fs::write(&img_path, &raw).unwrap();

    assert_e2fsck_ok(&img_path, 0, orig_len, "F1 original");
    let before_hash = file_sha256(&img_path);
    let plan = plan_ext(&img_path, 0, orig_len, shrunk_len).unwrap();
    assert_eq!(plan.direction, "shrink");
    assert_eq!(file_sha256(&img_path), before_hash);

    apply_ext(&img_path, 0, orig_len, shrunk_len).unwrap();
    let live_s = read_live_map(&img_path, 0, shrunk_len);
    for (p, h, sz) in &expected {
        let got = &live_s[p];
        assert_eq!((&got.1, got.2), (h, *sz), "F1 shrunk mismatch on {p}");
    }
    assert_e2fsck_ok(&img_path, 0, shrunk_len, "F1 shrunk 32 MiB");

    // Grow across 128 MiB boundary to add a brand-new block group 1 (with backup SB/GDT & resize_inode!).
    apply_ext(&img_path, 0, shrunk_len, grown_len).unwrap();
    let sb = read_super(&img_path, 0, grown_len);
    assert_eq!(sb.groups, 2);
    let live_g = read_live_map(&img_path, 0, grown_len);
    for (p, h, sz) in &expected {
        let got = &live_g[p];
        assert_eq!((&got.1, got.2), (h, *sz), "F1 grown mismatch on {p}");
    }
    assert_e2fsck_ok(&img_path, 0, grown_len, "F1 grown 160 MiB");
}

#[test]
fn real_kernel_fixture_f2_multigroup_shrink_and_grow_pass_e2fsck() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("f2.img");
    let raw = decompress_fixture("tests/fixtures/images/F2/before.img.zst");
    let expected = fixture_expected_hashes("tests/fixtures/images/F2/expected.json");
    let orig_len = raw.len() as u64; // 64 MiB (8 groups of 8192 * 1024)
    let shrunk_len = 32 * 1024 * 1024u64; // 32 MiB (4 groups, drops backup groups 5 & 7!)
    let grown_len = 48 * 1024 * 1024u64; // 48 MiB (6 groups, re-adds backup group 5!)
    std::fs::write(&img_path, &raw).unwrap();

    assert_e2fsck_ok(&img_path, 0, orig_len, "F2 original");
    apply_ext(&img_path, 0, orig_len, shrunk_len).unwrap();
    let sb_s = read_super(&img_path, 0, shrunk_len);
    assert_eq!(sb_s.groups, 4);
    let live_s = read_live_map(&img_path, 0, shrunk_len);
    for (p, h, sz) in &expected {
        let got = &live_s[p];
        assert_eq!((&got.1, got.2), (h, *sz), "F2 shrunk mismatch on {p}");
    }
    assert_e2fsck_ok(&img_path, 0, shrunk_len, "F2 shrunk 32 MiB");

    apply_ext(&img_path, 0, shrunk_len, grown_len).unwrap();
    let sb_g = read_super(&img_path, 0, grown_len);
    assert_eq!(sb_g.groups, 6);
    let live_g = read_live_map(&img_path, 0, grown_len);
    for (p, h, sz) in &expected {
        let got = &live_g[p];
        assert_eq!((&got.1, got.2), (h, *sz), "F2 grown mismatch on {p}");
    }
    assert_e2fsck_ok(&img_path, 0, grown_len, "F2 grown 48 MiB");

    // Grow across the 16-group GDT boundary (18 groups = 144 MiB), consuming 1 reserved GDT block!
    let cross_len = 144 * 1024 * 1024u64;
    apply_ext(&img_path, 0, grown_len, cross_len).unwrap();
    let sb_c = read_super(&img_path, 0, cross_len);
    assert_eq!(sb_c.groups, 18);
    assert_eq!(sb_c.reserved_gdt, 255);
    let live_c = read_live_map(&img_path, 0, cross_len);
    for (p, h, sz) in &expected {
        let got = &live_c[p];
        assert_eq!((&got.1, got.2), (h, *sz), "F2 GDT-cross mismatch on {p}");
    }
    assert_e2fsck_ok(&img_path, 0, cross_len, "F2 grown 144 MiB (GDT cross)");
}

#[test]
fn ext_honest_refusals_write_zero_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let bs = 4096usize;
    let bpg = 128usize;
    let ipg = 64usize;
    let orig_len = (2 * bpg * bs) as u64;

    // 1. DIRTY_FILESYSTEM (INCOMPAT_RECOVER, s_state != 1, journal s_start != 0).
    let mut b = ExtBuilder::new(bs, bpg, ipg, 2 * bpg, 256, true, true, 0);
    b.init_root_dir();
    let jblks = b.init_journal(0, 4);
    let clean_img = b.finish();

    for (name, mutate) in [
        (
            "needs_recovery",
            Box::new(|img: &mut [u8]| {
                let inc = u32::from_le_bytes(
                    img[1024 + INCOMPAT..1024 + INCOMPAT + 4]
                        .try_into()
                        .unwrap(),
                );
                put32(&mut img[1024..2048], INCOMPAT, inc | 0x4);
            }) as Box<dyn Fn(&mut [u8])>,
        ),
        (
            "dirty_state",
            Box::new(|img: &mut [u8]| {
                put16(&mut img[1024..2048], STATE, 0);
            }),
        ),
        (
            "dirty_journal_start",
            Box::new(move |img: &mut [u8]| {
                let off = jblks[0] as usize * bs + J_START;
                img[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
            }),
        ),
    ] {
        let p = dir.path().join(format!("{name}.img"));
        let mut copy = clean_img.clone();
        mutate(&mut copy);
        std::fs::write(&p, &copy).unwrap();
        let h = file_sha256(&p);
        let err = apply_ext(&p, 0, orig_len, (bpg * bs) as u64).unwrap_err();
        assert!(
            err.to_string().contains("DIRTY_FILESYSTEM"),
            "{name}: {err}"
        );
        assert_eq!(file_sha256(&p), h, "{name} modified image on refusal");
    }

    // 2. INSUFFICIENT_SPACE (surviving group has fewer free blocks than tail data).
    let mut b2 = ExtBuilder::new(bs, bpg, ipg, 2 * bpg, 256, true, false, 0);
    b2.init_root_dir();
    let mut g0_fill = Vec::new();
    for _ in 0..100 {
        // fill almost all of group 0
        let base = b2.first_data;
        if let Some(rel) = (0..bpg).find(|&r| !get_bit(&b2.bb[0], r)) {
            set_bit(&mut b2.bb[0], rel);
            g0_fill.push((base + rel) as u64);
        }
    }
    let mut g1_big = Vec::new();
    for _ in 0..40 {
        g1_big.push(b2.alloc_block_in(1, 0));
    }
    let big_data = pattern_bytes(40 * bs, 9);
    b2.add_file_extents(2, "big.bin", 0, &[g1_big], &big_data, None);
    let _ = g0_fill;
    let p_space = dir.path().join("space.img");
    std::fs::write(&p_space, b2.finish()).unwrap();
    let h_space = file_sha256(&p_space);
    let err = apply_ext(&p_space, 0, orig_len, (bpg * bs) as u64).unwrap_err();
    assert!(err.to_string().contains("INSUFFICIENT_SPACE"), "{err}");
    assert_eq!(file_sha256(&p_space), h_space);

    // 3. EXT_JOURNAL_IN_TAIL (journal block sits in truncated group 1).
    let mut b3 = ExtBuilder::new(bs, bpg, ipg, 2 * bpg, 256, true, true, 0);
    b3.init_root_dir();
    b3.init_journal(1, 4);
    let p_jtail = dir.path().join("jtail.img");
    std::fs::write(&p_jtail, b3.finish()).unwrap();
    let h_jtail = file_sha256(&p_jtail);
    let err = apply_ext(&p_jtail, 0, orig_len, (bpg * bs) as u64).unwrap_err();
    assert!(err.to_string().contains("EXT_JOURNAL_IN_TAIL"), "{err}");
    assert_eq!(file_sha256(&p_jtail), h_jtail);

    // 4. EXT_GDT_LIMIT (reserved_gdt = 0, try growing past 64 groups in 1 x 4K GDT block).
    let p_gdt = dir.path().join("gdt.img");
    std::fs::write(&p_gdt, &clean_img).unwrap();
    let h_gdt = file_sha256(&p_gdt);
    let too_big = (65 * bpg * bs) as u64;
    let err = apply_ext(&p_gdt, 0, orig_len, too_big).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("EXT_GDT_LIMIT") && msg.contains("max_bytes="),
        "{msg}"
    );
    assert_eq!(file_sha256(&p_gdt), h_gdt);

    // 5. Unsupported features (bigalloc, meta_bg, inline_data, encrypt).
    for (name, off, bit) in [
        ("bigalloc", RO_COMPAT, 0x200u32),
        ("meta_bg", INCOMPAT, 0x10u32),
        ("inline_data", INCOMPAT, 0x8000u32),
        ("encrypt", INCOMPAT, 0x10000u32),
    ] {
        let p = dir.path().join(format!("{name}.img"));
        let mut copy = clean_img.clone();
        let cur = u32::from_le_bytes(copy[1024 + off..1024 + off + 4].try_into().unwrap());
        put32(&mut copy[1024..2048], off, cur | bit);
        std::fs::write(&p, &copy).unwrap();
        let h = file_sha256(&p);
        let err = plan_ext(&p, 0, orig_len, (bpg * bs) as u64).unwrap_err();
        assert!(
            err.to_string().contains("UNSUPPORTED_FEATURE"),
            "{name}: {err}"
        );
        assert_eq!(file_sha256(&p), h);
    }

    // 6. Verify surviving-inode exhaustion also refuses INSUFFICIENT_SPACE with 0 bytes written.
    let mut b4 = ExtBuilder::new(bs, bpg, 16, 2 * bpg, 256, true, false, 0);
    b4.init_root_dir();
    for g0_i in 0..6 {
        let _ = b4.add_dir(2, &format!("fill_{g0_i}"), 0, false);
    }
    let tail_ino = b4.add_dir(2, "tail_only", 1, false);
    let _ = tail_ino;
    let p_inodes = dir.path().join("no_inodes.img");
    std::fs::write(&p_inodes, b4.finish()).unwrap();
    let h_inodes = file_sha256(&p_inodes);
    let err = apply_ext(&p_inodes, 0, orig_len, (bpg * bs) as u64).unwrap_err();
    assert!(err.to_string().contains("INSUFFICIENT_SPACE"), "{err}");
    assert_eq!(file_sha256(&p_inodes), h_inodes);
}
