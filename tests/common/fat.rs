//! FAT12, FAT16, FAT32 and exFAT images written byte by byte from the public Microsoft
//! specifications (fatgen103 and the exFAT specification), for tests. No mkfs, no mount.
//!
//! Shared by the unit tests in `src/fs_fat` and by `tests/fat.rs`.
#![allow(dead_code)]

use std::collections::HashMap;

fn put16(img: &mut [u8], at: usize, v: u16) {
    img[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(img: &mut [u8], at: usize, v: u32) {
    img[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(img: &mut [u8], at: usize, v: u64) {
    img[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// 2024-05-06 12:34:56 in DOS form.
pub const DOS_DATE: u16 = ((2024 - 1980) << 9) | (5 << 5) | 6;
pub const DOS_TIME: u16 = (12 << 11) | (34 << 5) | (56 / 2);
/// The same moment as Unix seconds, read as UTC.
pub const DOS_UNIX: i64 = 1_714_998_896;

/// Pattern bytes that differ from cluster to cluster, so a wrong cluster changes the hash.
pub fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[1] ^ seed ^ (i / 512) as u8)
        .collect()
}

/// fatgen103 section 7 short-name checksum.
pub fn short_checksum(name: &[u8; 11]) -> u8 {
    name.iter()
        .fold(0u8, |s, &b| s.rotate_right(1).wrapping_add(b))
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Dir {
    /// The FAT12/16 root area, or the FAT32 root cluster.
    Root,
    Cluster(u32),
}

/// A short entry, its long-name entries and its clusters.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Byte offsets of every directory entry of the name, the short one last.
    pub slots: Vec<usize>,
    pub clusters: Vec<u32>,
    pub size: usize,
}

pub struct Fat {
    pub img: Vec<u8>,
    pub bits: u8,
    pub sector: usize,
    pub spc: usize,
    pub reserved: usize,
    pub fats: usize,
    pub fat_sectors: usize,
    pub root_entries: usize,
    pub clusters: u32,
    next: u32,
    used: HashMap<Dir, usize>,
    dir_clusters: HashMap<Dir, Vec<u32>>,
}

impl Fat {
    /// A new, empty volume. `bits` is 12, 16 or 32.
    pub fn new(bits: u8) -> Self {
        let (sector, spc, reserved, fats, root_entries, clusters): (
            usize,
            usize,
            usize,
            usize,
            usize,
            u32,
        ) = match bits {
            12 => (512, 1, 1, 2, 224, 2847u32),
            16 => (512, 1, 4, 2, 512, 4200),
            _ => (512, 1, 32, 2, 0, 65_600),
        };
        let entry_bits = usize::from(bits);
        let fat_sectors = ((clusters as usize + 2) * entry_bits)
            .div_ceil(8)
            .div_ceil(sector);
        let root_sectors = (root_entries * 32).div_ceil(sector);
        let total = reserved + fats * fat_sectors + root_sectors + clusters as usize * spc;
        let mut f = Self {
            img: vec![0; total * sector],
            bits,
            sector,
            spc,
            reserved,
            fats,
            fat_sectors,
            root_entries,
            clusters,
            next: 2,
            used: HashMap::new(),
            dir_clusters: HashMap::new(),
        };
        let b = &mut f.img;
        b[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
        b[3..11].copy_from_slice(b"TESTFAT ");
        put16(b, 11, sector as u16);
        b[13] = spc as u8;
        put16(b, 14, reserved as u16);
        b[16] = fats as u8;
        put16(b, 17, root_entries as u16);
        if total < 0x10000 && bits != 32 {
            put16(b, 19, total as u16);
        } else {
            put32(b, 32, total as u32);
        }
        b[21] = 0xf8;
        if bits == 32 {
            put32(b, 36, fat_sectors as u32);
            put16(b, 40, 0); // mirrored
            put32(b, 44, 2); // root cluster
            put16(b, 48, 1); // FSInfo
            put16(b, 50, 6); // backup boot sector
            b[66] = 0x29;
            put32(b, 67, 0x1234_5678);
            b[71..82].copy_from_slice(b"TESTVOL    ");
            b[82..90].copy_from_slice(b"FAT32   ");
        } else {
            put16(b, 22, fat_sectors as u16);
            b[38] = 0x29;
            put32(b, 39, 0x1234_5678);
            b[43..54].copy_from_slice(b"TESTVOL    ");
            b[54..62].copy_from_slice(if bits == 12 { b"FAT12   " } else { b"FAT16   " });
        }
        b[510] = 0x55;
        b[511] = 0xaa;
        // Reserved entries 0 and 1: media byte, and the clean-shutdown bits set.
        for copy in 0..fats {
            f.set_fat(copy, 0, 0xffff_fff8);
            f.set_fat(copy, 1, 0xffff_ffff);
        }
        if bits == 32 {
            let s = sector;
            put32(&mut f.img, s, 0x4161_5252);
            put32(&mut f.img, s + 484, 0x6141_7272);
            put32(&mut f.img, s + 508, 0xaa55_0000);
            let boot: Vec<u8> = f.img[..sector].to_vec();
            f.img[6 * sector..7 * sector].copy_from_slice(&boot);
            // The root directory: four chained clusters starting at cluster 2.
            let root = f.alloc(4, false);
            f.chain(&root);
            f.dir_clusters.insert(Dir::Root, root);
        }
        f
    }

    pub fn cluster_bytes(&self) -> usize {
        self.sector * self.spc
    }

    pub fn fat_offset(&self, copy: usize) -> usize {
        (self.reserved + copy * self.fat_sectors) * self.sector
    }

    fn root_offset(&self) -> usize {
        (self.reserved + self.fats * self.fat_sectors) * self.sector
    }

    pub fn heap(&self) -> usize {
        self.root_offset() + (self.root_entries * 32).div_ceil(self.sector) * self.sector
    }

    pub fn cluster_offset(&self, c: u32) -> usize {
        self.heap() + (c as usize - 2) * self.cluster_bytes()
    }

    /// Write a raw FAT value into one copy.
    pub fn set_fat(&mut self, copy: usize, cluster: u32, value: u32) {
        let base = self.fat_offset(copy);
        match self.bits {
            12 => {
                let at = base + cluster as usize + cluster as usize / 2;
                let mut pair = u16::from_le_bytes([self.img[at], self.img[at + 1]]);
                let v = (value & 0xfff) as u16;
                pair = if cluster % 2 == 1 {
                    (pair & 0x000f) | (v << 4)
                } else {
                    (pair & 0xf000) | v
                };
                put16(&mut self.img, at, pair);
            }
            16 => put16(&mut self.img, base + cluster as usize * 2, value as u16),
            _ => put32(
                &mut self.img,
                base + cluster as usize * 4,
                value & 0x0fff_ffff,
            ),
        }
    }

    fn eoc(&self) -> u32 {
        match self.bits {
            12 => 0xfff,
            16 => 0xffff,
            _ => 0x0fff_ffff,
        }
    }

    /// Hand out `n` clusters; with `gap`, leave one free cluster after each.
    pub fn alloc(&mut self, n: usize, gap: bool) -> Vec<u32> {
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(self.next);
            self.next += if gap { 2 } else { 1 };
        }
        out
    }

    /// Skip clusters, so later files start further on.
    pub fn skip(&mut self, n: u32) {
        self.next += n;
    }

    /// Link clusters in every FAT copy and end the chain.
    pub fn chain(&mut self, clusters: &[u32]) {
        let eoc = self.eoc();
        for copy in 0..self.fats {
            for (i, &c) in clusters.iter().enumerate() {
                let next = clusters.get(i + 1).copied().unwrap_or(eoc);
                self.set_fat(copy, c, next);
            }
        }
    }

    pub fn free(&mut self, clusters: &[u32]) {
        for copy in 0..self.fats {
            for &c in clusters {
                self.set_fat(copy, c, 0);
            }
        }
    }

    pub fn write(&mut self, clusters: &[u32], data: &[u8]) {
        let cb = self.cluster_bytes();
        for (i, chunk) in data.chunks(cb).enumerate() {
            let at = self.cluster_offset(clusters[i]);
            self.img[at..at + chunk.len()].copy_from_slice(chunk);
        }
    }

    fn slot(&mut self, dir: Dir) -> usize {
        let n = self.used.entry(dir).or_insert(0);
        let index = *n;
        *n += 1;
        match dir {
            Dir::Root if self.bits != 32 => self.root_offset() + index * 32,
            _ => {
                let per = self.cluster_bytes() / 32;
                let clusters = match dir {
                    Dir::Root => self.dir_clusters[&Dir::Root].clone(),
                    Dir::Cluster(c) => self.dir_clusters.get(&dir).cloned().unwrap_or(vec![c]),
                };
                self.cluster_offset(clusters[index / per]) + (index % per) * 32
            }
        }
    }

    /// Write long-name entries (when `long` is set) and the short entry.
    pub fn entry(
        &mut self,
        dir: Dir,
        long: Option<&str>,
        short: &[u8; 11],
        attr: u8,
        first: u32,
        size: u32,
    ) -> Vec<usize> {
        let mut slots = Vec::new();
        if let Some(long) = long {
            let units: Vec<u16> = long.encode_utf16().collect();
            let parts = units.len().div_ceil(13);
            let chk = short_checksum(short);
            for i in (1..=parts).rev() {
                let at = self.slot(dir);
                let mut chars = [0xffffu16; 13];
                for (k, c) in chars.iter_mut().enumerate() {
                    let idx = (i - 1) * 13 + k;
                    *c = match idx.cmp(&units.len()) {
                        std::cmp::Ordering::Less => units[idx],
                        std::cmp::Ordering::Equal => 0,
                        std::cmp::Ordering::Greater => 0xffff,
                    };
                }
                let e = &mut self.img[at..at + 32];
                e.fill(0);
                e[0] = i as u8 | if i == parts { 0x40 } else { 0 };
                e[11] = 0x0f;
                e[13] = chk;
                for (k, &c) in chars.iter().enumerate() {
                    let off = match k {
                        0..=4 => 1 + 2 * k,
                        5..=10 => 14 + 2 * (k - 5),
                        _ => 28 + 2 * (k - 11),
                    };
                    e[off..off + 2].copy_from_slice(&c.to_le_bytes());
                }
                slots.push(at);
            }
        }
        let at = self.slot(dir);
        let e = &mut self.img[at..at + 32];
        e.fill(0);
        e[..11].copy_from_slice(short);
        e[11] = attr;
        put16(e, 20, (first >> 16) as u16);
        put16(e, 22, DOS_TIME);
        put16(e, 24, DOS_DATE);
        put16(e, 26, first as u16);
        put32(e, 28, size);
        slots.push(at);
        slots
    }

    /// A file in `dir`, written into new clusters (with a free cluster between each when
    /// `fragmented`).
    pub fn file(
        &mut self,
        dir: Dir,
        long: Option<&str>,
        short: &[u8; 11],
        data: &[u8],
        fragmented: bool,
    ) -> Entry {
        let n = data.len().div_ceil(self.cluster_bytes());
        let clusters = self.alloc(n, fragmented);
        self.chain(&clusters);
        self.write(&clusters, data);
        let first = clusters.first().copied().unwrap_or(0);
        let slots = self.entry(dir, long, short, 0x20, first, data.len() as u32);
        Entry {
            slots,
            clusters,
            size: data.len(),
        }
    }

    /// A folder of `n` chained clusters with its "." and ".." entries.
    pub fn folder(
        &mut self,
        dir: Dir,
        long: Option<&str>,
        short: &[u8; 11],
        n: usize,
    ) -> (Entry, Dir) {
        let clusters = self.alloc(n, false);
        self.chain(&clusters);
        let first = clusters[0];
        let slots = self.entry(dir, long, short, 0x10, first, 0);
        let me = Dir::Cluster(first);
        self.dir_clusters.insert(me, clusters.clone());
        let parent = match dir {
            Dir::Root => 0,
            Dir::Cluster(c) => c,
        };
        self.entry(me, None, b".          ", 0x10, first, 0);
        self.entry(me, None, b"..         ", 0x10, parent, 0);
        (
            Entry {
                slots,
                clusters,
                size: 0,
            },
            me,
        )
    }

    /// Delete as fatgen103 describes: 0xE5 in the first byte of every entry of the name,
    /// and the chain freed in every FAT copy.
    pub fn delete(&mut self, e: &Entry) {
        for &at in &e.slots {
            self.img[at] = 0xe5;
        }
        self.free(&e.clusters);
    }
}

/// exFAT images: 512-byte sectors, 4 KiB clusters, one FAT.
pub struct ExFat {
    pub img: Vec<u8>,
    pub fat_offset: usize,
    pub heap: usize,
    pub clusters: u32,
    pub cluster: usize,
    pub bitmap_cluster: u32,
    pub root: u32,
    next: u32,
    used: HashMap<u32, usize>,
}

/// One exFAT entry set.
#[derive(Clone, Debug)]
pub struct ExEntry {
    pub at: usize,
    pub entries: usize,
    pub clusters: Vec<u32>,
    pub size: usize,
}

pub fn boot_checksum(region: &[u8], sector: usize) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in region[..11 * sector].iter().enumerate() {
        if i == 106 || i == 107 || i == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

fn upcase_table() -> Vec<u8> {
    let mut units: Vec<u16> = vec![0xffff, 0x61];
    units.extend((0..26u16).map(|i| 0x41 + i));
    units.extend([0xffff, (0x1_0000u32 - 0x7b) as u16]);
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}

fn name_hash(name: &[u16]) -> u16 {
    let mut h = 0u16;
    for &u in name {
        let up = if (0x61..=0x7a).contains(&u) {
            u - 0x20
        } else {
            u
        };
        h = h.rotate_right(1).wrapping_add(up & 0xff);
        h = h.rotate_right(1).wrapping_add(up >> 8);
    }
    h
}

fn set_checksum(set: &[u8]) -> u16 {
    set.iter().enumerate().fold(0u16, |s, (i, &b)| {
        if i == 2 || i == 3 {
            s
        } else {
            s.rotate_right(1).wrapping_add(u16::from(b))
        }
    })
}

impl ExFat {
    pub fn new() -> Self {
        let sector = 512usize;
        let cluster = 4096usize;
        let clusters = 1024u32;
        let fat_offset_s = 32usize;
        let fat_len_s = 16usize;
        let heap_s = 64usize;
        let total_s = heap_s + clusters as usize * (cluster / sector);
        let mut x = Self {
            img: vec![0; total_s * sector],
            fat_offset: fat_offset_s * sector,
            heap: heap_s * sector,
            clusters,
            cluster,
            bitmap_cluster: 2,
            root: 4,
            next: 5,
            used: HashMap::new(),
        };
        let b = &mut x.img;
        b[0..3].copy_from_slice(&[0xeb, 0x76, 0x90]);
        b[3..11].copy_from_slice(b"EXFAT   ");
        put64(b, 72, total_s as u64);
        put32(b, 80, fat_offset_s as u32);
        put32(b, 84, fat_len_s as u32);
        put32(b, 88, heap_s as u32);
        put32(b, 92, clusters);
        put32(b, 96, 4);
        put32(b, 100, 0xcafe_f00d);
        put16(b, 104, 0x0100);
        b[108] = 9;
        b[109] = 3;
        b[110] = 1;
        b[510] = 0x55;
        b[511] = 0xaa;
        for s in 1..=8 {
            put32(b, s * sector + 508, 0xaa55_0000);
        }
        x.seal_boot();
        x.set_fat(0, 0xffff_fff8);
        x.set_fat(1, 0xffff_ffff);
        // Bitmap in cluster 2, up-case table in 3, root in 4.
        for c in 2..=4 {
            x.set_fat(c, 0xffff_ffff);
            x.mark(c, true);
        }
        let table = upcase_table();
        let at = x.cluster_offset(3);
        x.img[at..at + table.len()].copy_from_slice(&table);
        let checksum = table
            .iter()
            .fold(0u32, |s, &b| s.rotate_right(1).wrapping_add(u32::from(b)));
        let mut e = [0u8; 32];
        e[0] = 0x81;
        put32(&mut e, 20, 2);
        put64(&mut e, 24, u64::from(clusters).div_ceil(8));
        x.put_entry(4, &e);
        let mut e = [0u8; 32];
        e[0] = 0x82;
        put32(&mut e, 4, checksum);
        put32(&mut e, 20, 3);
        put64(&mut e, 24, table.len() as u64);
        x.put_entry(4, &e);
        let mut e = [0u8; 32];
        e[0] = 0x83;
        let label: Vec<u16> = "STICK".encode_utf16().collect();
        e[1] = label.len() as u8;
        for (i, u) in label.iter().enumerate() {
            put16(&mut e, 2 + 2 * i, *u);
        }
        x.put_entry(4, &e);
        x
    }

    /// Write the boot checksum sector and copy the main boot region to the backup.
    pub fn seal_boot(&mut self) {
        let sector = 512;
        let sum = boot_checksum(&self.img[..12 * sector], sector);
        for i in 0..sector / 4 {
            put32(&mut self.img, 11 * sector + 4 * i, sum);
        }
        let main: Vec<u8> = self.img[..12 * sector].to_vec();
        self.img[12 * sector..24 * sector].copy_from_slice(&main);
    }

    pub fn cluster_offset(&self, c: u32) -> usize {
        self.heap + (c as usize - 2) * self.cluster
    }

    pub fn set_fat(&mut self, c: u32, v: u32) {
        put32(&mut self.img, self.fat_offset + c as usize * 4, v);
    }

    pub fn mark(&mut self, c: u32, used: bool) {
        let at = self.cluster_offset(self.bitmap_cluster) + (c as usize - 2) / 8;
        let bit = 1u8 << ((c as usize - 2) % 8);
        if used {
            self.img[at] |= bit;
        } else {
            self.img[at] &= !bit;
        }
    }

    fn put_entry(&mut self, dir: u32, e: &[u8; 32]) -> usize {
        let base = self.cluster_offset(dir);
        let n = self.used.entry(dir).or_insert(0);
        let at = base + *n * 32;
        *n += 1;
        self.img[at..at + 32].copy_from_slice(e);
        at
    }

    pub fn alloc(&mut self, n: usize, gap: bool) -> Vec<u32> {
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(self.next);
            self.next += if gap { 2 } else { 1 };
        }
        out
    }

    pub fn skip(&mut self, n: u32) {
        self.next += n;
    }

    /// Write an entry set. `contiguous` sets NoFatChain and leaves the FAT alone.
    pub fn set(
        &mut self,
        dir: u32,
        name: &str,
        attributes: u16,
        clusters: &[u32],
        size: usize,
        contiguous: bool,
    ) -> ExEntry {
        let units: Vec<u16> = name.encode_utf16().collect();
        let names = units.len().div_ceil(15);
        let mut set = vec![0u8; (2 + names) * 32];
        set[0] = 0x85;
        set[1] = (1 + names) as u8;
        put16(&mut set, 4, attributes);
        let stamp: u32 =
            ((2024 - 1980) << 25) | (5 << 21) | (6 << 16) | (12 << 11) | (34 << 5) | 28;
        put32(&mut set, 8, stamp);
        put32(&mut set, 12, stamp);
        put32(&mut set, 16, stamp);
        set[23] = 0x80 | 36; // UTC+9 in 15-minute steps
        let s = 32;
        set[s] = 0xc0;
        set[s + 1] = 0x01 | if contiguous { 0x02 } else { 0 };
        set[s + 3] = units.len() as u8;
        put16(&mut set, s + 4, name_hash(&units));
        put64(&mut set, s + 8, size as u64);
        put32(&mut set, s + 20, clusters.first().copied().unwrap_or(0));
        put64(&mut set, s + 24, size as u64);
        for k in 0..names {
            let at = 64 + k * 32;
            set[at] = 0xc1;
            for c in 0..15 {
                if let Some(u) = units.get(k * 15 + c) {
                    put16(&mut set, at + 2 + 2 * c, *u);
                }
            }
        }
        let chk = set_checksum(&set);
        put16(&mut set, 2, chk);
        let mut first = None;
        for e in set.chunks(32) {
            let at = self.put_entry(dir, e.try_into().unwrap());
            first.get_or_insert(at);
        }
        ExEntry {
            at: first.unwrap(),
            entries: 2 + names,
            clusters: clusters.to_vec(),
            size,
        }
    }

    pub fn file(
        &mut self,
        dir: u32,
        name: &str,
        data: &[u8],
        contiguous: bool,
        fragmented: bool,
    ) -> ExEntry {
        let n = data.len().div_ceil(self.cluster);
        let clusters = self.alloc(n, fragmented);
        for &c in &clusters {
            self.mark(c, true);
        }
        if !contiguous {
            for (i, &c) in clusters.iter().enumerate() {
                let next = clusters.get(i + 1).copied().unwrap_or(0xffff_ffff);
                self.set_fat(c, next);
            }
        }
        for (i, chunk) in data.chunks(self.cluster).enumerate() {
            let at = self.cluster_offset(clusters[i]);
            self.img[at..at + chunk.len()].copy_from_slice(chunk);
        }
        self.set(dir, name, 0x20, &clusters, data.len(), contiguous)
    }

    /// A folder of one cluster, stored contiguously.
    pub fn folder(&mut self, dir: u32, name: &str) -> (ExEntry, u32) {
        let clusters = self.alloc(1, false);
        self.mark(clusters[0], true);
        let e = self.set(dir, name, 0x10, &clusters, self.cluster, true);
        (e, clusters[0])
    }

    /// Delete as the specification describes: InUse cleared in every entry of the set,
    /// the clusters freed in the bitmap. The FAT is left as it was.
    pub fn delete(&mut self, e: &ExEntry) {
        for k in 0..e.entries {
            self.img[e.at + k * 32] &= 0x7f;
        }
        for &c in &e.clusters {
            self.mark(c, false);
        }
    }
}

impl Default for ExFat {
    fn default() -> Self {
        Self::new()
    }
}

/// A small deterministic generator for corruption tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}
