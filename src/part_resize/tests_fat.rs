//! Exhaustive tests for pure-Rust FAT16, FAT32, and exFAT offline resizers, including
//! tail-occupied shrink, NoFatChain-to-FAT conversion, nested directory relocation,
//! bitmap cluster growth, honest refusals, and real `/sbin/fsck.vfat -n` & `/sbin/fsck.exfat -n`
//! verification on Linux.

use super::{
    exfat::{apply_exfat, plan_exfat},
    fat::{apply_fat, plan_fat},
    le16, le32, le64,
};
use crate::fs_fat::{Media, Volume, layout::*, tests::image as fixture};
use crate::progress::Progress;
use fixture::{Dir, pattern};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const MIB: usize = 1 << 20;

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

struct SliceMedia(Vec<u8>);

impl Media for SliceMedia {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> crate::error::Result<()> {
        let start = at as usize;
        let end = start + out.len();
        out.copy_from_slice(&self.0[start..end]);
        Ok(())
    }
    fn impaired(&self) -> bool {
        false
    }
}

fn read_all_live_hashes(path: &Path, offset: u64, len: u64) -> BTreeMap<String, String> {
    let full = fs::read(path).expect("read image");
    let start = offset as usize;
    let end = start + len as usize;
    let mut media = SliceMedia(full[start..end].to_vec());
    let vol = Volume::open(&mut media, &Progress::new(false)).expect("Volume::open");
    assert!(
        !vol.geometry.dirty,
        "volume unexpectedly dirty: {:?}",
        vol.warnings
    );
    let mut out = BTreeMap::new();
    for node in &vol.live {
        if node.directory {
            continue;
        }
        let (runs, stop, disagree) = vol.live_runs(node);
        assert!(
            stop.is_none(),
            "abnormal chain stop for {}: {stop:?}",
            node.path
        );
        assert!(!disagree, "FAT copies disagree for {}", node.path);
        let mut buf = Vec::with_capacity(node.size as usize);
        let cb = u64::from(vol.geometry.cluster_bytes);
        for (first, count) in runs {
            for i in 0..count {
                let c = first + i;
                let off = vol.geometry.cluster_offset(c).expect("valid cluster") as usize;
                let take = ((node.size - buf.len() as u64).min(cb)) as usize;
                if take == 0 {
                    break;
                }
                buf.extend_from_slice(&media.0[off..off + take]);
            }
        }
        assert_eq!(
            buf.len() as u64,
            node.size,
            "size mismatch for {}",
            node.path
        );
        out.insert(node.path.clone(), sha256(&buf));
    }
    out
}

fn verify_fsck(tool: &str, path: &Path, offset: u64, len: u64, label: &str) {
    if !Path::new(tool).exists() {
        eprintln!("skipping {tool} for {label}: binary not present");
        return;
    }
    let slice_dir = tempfile::tempdir().expect("tempdir for fsck slice");
    let slice_path = slice_dir.path().join("slice.img");
    let full = fs::read(path).expect("read full image");
    let start = offset as usize;
    let end = start + len as usize;
    fs::write(&slice_path, &full[start..end]).expect("write slice");
    let out = Command::new(tool)
        .arg("-n")
        .arg(&slice_path)
        .output()
        .expect("run fsck");
    assert!(
        out.status.success(),
        "{tool} -n failed for {label} (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_disk_image(
    dir: &Path,
    name: &str,
    offset: usize,
    fs_img: &[u8],
    tail_pad: usize,
) -> PathBuf {
    let mut disk = vec![0xaa; offset + fs_img.len() + tail_pad];
    disk[offset..offset + fs_img.len()].copy_from_slice(fs_img);
    let path = dir.join(name);
    fs::write(&path, &disk).expect("write disk image");
    path
}

struct ExFatBuilder {
    img: Vec<u8>,
    fat_offset: usize,
    heap: usize,
    #[allow(dead_code)]
    clusters: u32,
    cluster: usize,
    bitmap_clusters: Vec<u32>,
    #[allow(dead_code)]
    root_cluster: u32,
    used_slots: BTreeMap<u32, usize>,
}

impl ExFatBuilder {
    fn new(clusters: u32, fat_len_s: u32, bitmap_c: u32, upcase_c: u32, root_c: u32) -> Self {
        let sector = 512usize;
        let cluster = 4096usize;
        let fat_offset_s = 32usize;
        let heap_s = (fat_offset_s + fat_len_s as usize).div_ceil(8) * 8;
        let total_s = heap_s + clusters as usize * (cluster / sector);
        let mut img = vec![0u8; total_s * sector];
        img[0..3].copy_from_slice(&[0xeb, 0x76, 0x90]);
        img[3..11].copy_from_slice(b"EXFAT   ");
        put64(&mut img, 72, total_s as u64);
        put32(&mut img, 80, fat_offset_s as u32);
        put32(&mut img, 84, fat_len_s);
        put32(&mut img, 88, heap_s as u32);
        put32(&mut img, 92, clusters);
        put32(&mut img, 96, root_c);
        put32(&mut img, 100, 0xcafe_babe);
        put16(&mut img, 104, 0x0100);
        img[108] = 9;
        img[109] = 3;
        img[110] = 1;
        img[510] = 0x55;
        img[511] = 0xaa;
        for s in 1..=8 {
            put32(&mut img, s * sector + 508, 0xaa55_0000);
        }
        let bm_bytes = u64::from(clusters).div_ceil(8);
        let bm_count = bm_bytes.div_ceil(cluster as u64) as u32;
        let bm_clusters: Vec<u32> = (bitmap_c..bitmap_c + bm_count).collect();
        let mut b = Self {
            img,
            fat_offset: fat_offset_s * sector,
            heap: heap_s * sector,
            clusters,
            cluster,
            bitmap_clusters: bm_clusters.clone(),
            root_cluster: root_c,
            used_slots: BTreeMap::new(),
        };
        b.set_fat(0, 0xffff_fff8);
        b.set_fat(1, 0xffff_ffff);
        for (i, &c) in bm_clusters.iter().enumerate() {
            let next = bm_clusters.get(i + 1).copied().unwrap_or(0xffff_ffff);
            b.set_fat(c, next);
        }
        b.set_fat(upcase_c, 0xffff_ffff);
        b.set_fat(root_c, 0xffff_ffff);
        for &c in bm_clusters.iter().chain([upcase_c, root_c].iter()) {
            b.mark(c, true);
        }
        let mut units: Vec<u16> = vec![0xffff, 0x61];
        units.extend((0..26u16).map(|i| 0x41 + i));
        units.extend([0xffff, (0x1_0000u32 - 0x7b) as u16]);
        let table: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
        let up_off = b.cluster_offset(upcase_c);
        b.img[up_off..up_off + table.len()].copy_from_slice(&table);
        let checksum = table
            .iter()
            .fold(0u32, |s, &x| s.rotate_right(1).wrapping_add(u32::from(x)));
        let mut e = [0u8; 32];
        e[0] = 0x81;
        put32(&mut e, 20, bm_clusters[0]);
        put64(&mut e, 24, bm_bytes);
        b.put_entry(root_c, &e);
        let mut e = [0u8; 32];
        e[0] = 0x82;
        put32(&mut e, 4, checksum);
        put32(&mut e, 20, upcase_c);
        put64(&mut e, 24, table.len() as u64);
        b.put_entry(root_c, &e);
        let mut e = [0u8; 32];
        e[0] = 0x83;
        let label: Vec<u16> = "RESIZE".encode_utf16().collect();
        e[1] = label.len() as u8;
        for (i, u) in label.iter().enumerate() {
            put16(&mut e, 2 + 2 * i, *u);
        }
        b.put_entry(root_c, &e);
        b.seal_boot();
        b
    }

    fn cluster_offset(&self, c: u32) -> usize {
        self.heap + (c as usize - 2) * self.cluster
    }

    fn set_fat(&mut self, c: u32, v: u32) {
        put32(&mut self.img, self.fat_offset + c as usize * 4, v);
    }

    fn mark(&mut self, c: u32, used: bool) {
        let bit = c as usize - 2;
        let bm_c_idx = bit / (self.cluster * 8);
        let in_c = bit % (self.cluster * 8);
        let bm_c = self.bitmap_clusters[bm_c_idx];
        let at = self.cluster_offset(bm_c) + in_c / 8;
        let mask = 1u8 << (in_c % 8);
        if used {
            self.img[at] |= mask;
        } else {
            self.img[at] &= !mask;
        }
    }

    fn put_entry(&mut self, dir: u32, e: &[u8; 32]) -> usize {
        let idx = {
            let slot = self.used_slots.entry(dir).or_insert(0);
            let cur = *slot;
            *slot += 1;
            cur
        };
        let at = self.cluster_offset(dir) + idx * 32;
        self.img[at..at + 32].copy_from_slice(e);
        at
    }

    fn set_entry(
        &mut self,
        dir: u32,
        name: &str,
        attributes: u16,
        clusters: &[u32],
        size: usize,
        contiguous: bool,
    ) -> usize {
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
        set[23] = 0x80 | 36;
        let s = 32;
        set[s] = 0xc0;
        set[s + 1] = 0x01 | if contiguous { 0x02 } else { 0 };
        set[s + 3] = units.len() as u8;
        let mut h = 0u16;
        for &u in &units {
            let up = if (0x61..=0x7a).contains(&u) {
                u - 0x20
            } else {
                u
            };
            h = h.rotate_right(1).wrapping_add(up & 0xff);
            h = h.rotate_right(1).wrapping_add(up >> 8);
        }
        put16(&mut set, s + 4, h);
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
        let chk = crate::fs_fat::exfat::set_checksum(&set);
        put16(&mut set, 2, chk);
        let mut first = 0;
        for (i, chunk) in set.chunks(32).enumerate() {
            let at = self.put_entry(dir, chunk.try_into().unwrap());
            if i == 0 {
                first = at;
            }
        }
        first
    }

    fn place_file(
        &mut self,
        dir: u32,
        name: &str,
        data: &[u8],
        clusters: &[u32],
        contiguous: bool,
    ) -> usize {
        for &c in clusters {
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
        self.set_entry(dir, name, 0x20, clusters, data.len(), contiguous)
    }

    fn place_dir(&mut self, parent: u32, name: &str, cluster: u32, contiguous: bool) {
        self.mark(cluster, true);
        if !contiguous {
            self.set_fat(cluster, 0xffff_ffff);
        }
        self.set_entry(parent, name, 0x10, &[cluster], self.cluster, contiguous);
    }

    fn seal_boot(&mut self) {
        let sector = 512usize;
        let sum = fixture::boot_checksum(&self.img[..12 * sector], sector);
        for i in 0..sector / 4 {
            put32(&mut self.img, 11 * sector + 4 * i, sum);
        }
        let main = self.img[..12 * sector].to_vec();
        self.img[12 * sector..24 * sector].copy_from_slice(&main);
    }
}

#[test]
fn fat32_tail_occupied_shrink_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let mut f = FatBuilder::new(32, 75_000, 620); // plenty of FAT capacity for grow tests too
    let old_len = f.img.len() as u64;
    let head_bytes = pattern(3 * 512 + 17, 11);
    let tail_bytes = pattern(5 * 512 + 33, 22);
    let straddle_bytes = pattern(4 * 512 + 9, 33);
    let nested_bytes = pattern(2 * 512 + 77, 44);
    let gone_bytes = pattern(512, 55);

    f.place_file(
        Dir::Root,
        Some("head file.txt"),
        b"HEADFI~1TXT",
        &head_bytes,
        &[6, 7, 8, 9],
    );
    let del_slots = f.entry(
        Dir::Root,
        Some("deleted.tmp"),
        b"DELETE~1TMP",
        0x20,
        0,
        gone_bytes.len() as u32,
    );
    for at in del_slots {
        f.img[at] = 0xe5;
    }
    // Tail file placed in rear 75-95% (clusters 68,000..=68,002 and 71,000..=71,002)
    f.place_file(
        Dir::Root,
        Some("tail archive.bin"),
        b"TAILAR~1BIN",
        &tail_bytes,
        &[68_000, 68_001, 68_002, 71_000, 71_001, 71_002],
    );
    // Straddling fragmented file crossing shrink boundary (new_limit = 65,532)
    f.place_file(
        Dir::Root,
        Some("straddle report.dat"),
        b"STRADD~1DAT",
        &straddle_bytes,
        &[20, 67_500, 25, 72_100, 30],
    );
    // Tail-placed nested subdirectory chain (level 1 in tail -> level 2 in tail -> file in tail)
    let sub1 = f.place_dir(Dir::Root, Some("Tail Folder"), b"TAILFO~1   ", 69_000);
    let sub2 = f.place_dir(sub1, Some("Deep Subdir"), b"DEEPSU~1   ", 70_500);
    f.place_file(
        sub2,
        Some("nested secret.bin"),
        b"NESTED~1BIN",
        &nested_bytes,
        &[73_000, 73_001, 73_002],
    );
    f.update_fsinfo();

    let offset = MIB as u64;
    let tail_pad = MIB;
    let path = write_disk_image(tmp.path(), "fat32.img", MIB, &f.img, tail_pad);
    let before_hashes = read_all_live_hashes(&path, offset, old_len);
    assert_eq!(before_hashes.len(), 4);
    let whole_before = sha256(&fs::read(&path).unwrap());

    let new_clusters = 65_530u64; // valid FAT32 (>= 65,525)
    let new_len = f.heap() as u64 + new_clusters * f.cluster_bytes() as u64;

    // Plan must be strictly read-only and report relocated tail clusters + affected entries.
    let plan = plan_fat(&path, offset, old_len, new_len).expect("plan_fat shrink");
    assert_eq!(plan.filesystem, "fat32");
    assert_eq!(plan.direction, "shrink");
    assert_eq!(plan.relocated_units, 13); // 6 tail + 2 straddle + 1 sub1 + 1 sub2 + 3 nested
    assert!(plan.affected_files.iter().any(|p| p == "/tail archive.bin"));
    assert!(
        plan.affected_files
            .iter()
            .any(|p| p == "/straddle report.dat")
    );
    assert!(plan.affected_files.iter().any(|p| p == "/Tail Folder"));
    assert!(
        plan.affected_files
            .iter()
            .any(|p| p == "/Tail Folder/Deep Subdir")
    );
    assert!(
        plan.affected_files
            .iter()
            .any(|p| p == "/Tail Folder/Deep Subdir/nested secret.bin")
    );
    assert_eq!(sha256(&fs::read(&path).unwrap()), whole_before);

    let applied = apply_fat(&path, offset, old_len, new_len).expect("apply_fat shrink");
    assert_eq!(applied.relocated_units, 13);

    // Bytes outside the partition slice remain untouched.
    let after_full = fs::read(&path).unwrap();
    assert!(after_full[..MIB].iter().all(|&b| b == 0xaa));
    assert!(
        after_full[MIB + old_len as usize..]
            .iter()
            .all(|&b| b == 0xaa)
    );

    // All live files match exact SHA-256 via necrofs's own fs_fat::Volume reader.
    let after_hashes = read_all_live_hashes(&path, offset, new_len);
    assert_eq!(after_hashes, before_hashes);

    // FAT1 == FAT2, zero entries >= new_limit, primary boot == backup boot.
    let slice = &after_full[MIB..MIB + new_len as usize];
    assert_eq!(&slice[..90], &slice[6 * 512..6 * 512 + 90]);
    let fat1_off = f.fat_offset(0);
    let fat2_off = f.fat_offset(1);
    let old_limit = (f.clusters + 2) as usize;
    let new_limit = (new_clusters + 2) as u32;
    for c in 2..old_limit {
        let e1 = le32(slice, fat1_off + c * 4).unwrap() & FAT32_MASK;
        let e2 = le32(slice, fat2_off + c * 4).unwrap() & FAT32_MASK;
        assert_eq!(e1, e2, "FAT1/FAT2 mismatch at cluster {c}");
        if (c as u32) < new_limit && e1 != 0 && e1 < 0x0fff_fff7 {
            assert!(e1 < new_limit, "FAT[{c}] points to tail cluster {e1}");
        }
        if (c as u32) >= new_limit {
            assert_eq!(e1, 0, "tail FAT[{c}] not cleared");
        }
    }

    // Real fsck.vfat -n verification!
    verify_fsck("/sbin/fsck.vfat", &path, offset, new_len, "fat32 shrink");
}

struct FatBuilder {
    img: Vec<u8>,
    bits: u8,
    sector: usize,
    spc: usize,
    reserved: usize,
    fats: usize,
    fat_sectors: usize,
    root_entries: usize,
    clusters: u32,
    used: HashMap<Dir, usize>,
    dir_clusters: HashMap<Dir, Vec<u32>>,
}

impl FatBuilder {
    fn new(bits: u8, clusters: u32, fat_sectors: usize) -> Self {
        let sector = 512usize;
        let spc = 1usize;
        let (reserved, fats, root_entries): (usize, usize, usize) =
            if bits == 32 { (32, 2, 0) } else { (4, 2, 512) };
        let root_sectors = (root_entries * 32).div_ceil(sector);
        let total = reserved + fats * fat_sectors + root_sectors + clusters as usize * spc;
        let mut img = vec![0u8; total * sector];
        img[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
        img[3..11].copy_from_slice(b"TESTFAT ");
        put16(&mut img, 11, sector as u16);
        img[13] = spc as u8;
        put16(&mut img, 14, reserved as u16);
        img[16] = fats as u8;
        put16(&mut img, 17, root_entries as u16);
        if total < 0x10000 && bits != 32 {
            put16(&mut img, 19, total as u16);
        } else {
            put32(&mut img, 32, total as u32);
        }
        img[21] = 0xf8;
        if bits == 32 {
            put32(&mut img, 36, fat_sectors as u32);
            put16(&mut img, 40, 0);
            put32(&mut img, 44, 2);
            put16(&mut img, 48, 1);
            put16(&mut img, 50, 6);
            img[66] = 0x29;
            put32(&mut img, 67, 0x1234_5678);
            img[71..82].copy_from_slice(b"TESTVOL    ");
            img[82..90].copy_from_slice(b"FAT32   ");
        } else {
            put16(&mut img, 22, fat_sectors as u16);
            img[38] = 0x29;
            put32(&mut img, 39, 0x1234_5678);
            img[43..54].copy_from_slice(b"TESTVOL    ");
            img[54..62].copy_from_slice(b"FAT16   ");
        }
        img[510] = 0x55;
        img[511] = 0xaa;
        let mut b = Self {
            img,
            bits,
            sector,
            spc,
            reserved,
            fats,
            fat_sectors,
            root_entries,
            clusters,
            used: HashMap::new(),
            dir_clusters: HashMap::new(),
        };
        for copy in 0..fats {
            b.set_fat(copy, 0, 0xffff_fff8);
            b.set_fat(copy, 1, 0xffff_ffff);
        }
        if bits == 32 {
            put32(&mut b.img, sector, 0x4161_5252);
            put32(&mut b.img, sector + 484, 0x6141_7272);
            put32(&mut b.img, sector + 508, 0xaa55_0000);
            let boot = b.img[..sector].to_vec();
            b.img[6 * sector..7 * sector].copy_from_slice(&boot);
            let root = vec![2, 3, 4, 5];
            b.chain(&root);
            b.dir_clusters.insert(Dir::Root, root);
            b.entry(Dir::Root, None, b"TESTVOL    ", ATTR_VOLUME_ID, 0, 0);
            b.update_fsinfo();
        } else {
            b.entry(Dir::Root, None, b"TESTVOL    ", ATTR_VOLUME_ID, 0, 0);
        }
        b
    }

    fn cluster_bytes(&self) -> usize {
        self.sector * self.spc
    }

    fn fat_offset(&self, copy: usize) -> usize {
        (self.reserved + copy * self.fat_sectors) * self.sector
    }

    fn root_offset(&self) -> usize {
        (self.reserved + self.fats * self.fat_sectors) * self.sector
    }

    fn heap(&self) -> usize {
        self.root_offset() + (self.root_entries * 32).div_ceil(self.sector) * self.sector
    }

    fn cluster_offset(&self, c: u32) -> usize {
        self.heap() + (c as usize - 2) * self.cluster_bytes()
    }

    fn set_fat(&mut self, copy: usize, c: u32, v: u32) {
        let base = self.fat_offset(copy);
        if self.bits == 16 {
            put16(&mut self.img, base + c as usize * 2, v as u16);
        } else {
            put32(&mut self.img, base + c as usize * 4, v & FAT32_MASK);
        }
    }

    fn chain(&mut self, clusters: &[u32]) {
        let eoc = if self.bits == 16 { 0xffff } else { 0x0fff_ffff };
        for copy in 0..self.fats {
            for (i, &c) in clusters.iter().enumerate() {
                let next = clusters.get(i + 1).copied().unwrap_or(eoc);
                self.set_fat(copy, c, next);
            }
        }
    }

    fn write(&mut self, clusters: &[u32], data: &[u8]) {
        let cb = self.cluster_bytes();
        for (i, chunk) in data.chunks(cb).enumerate() {
            let at = self.cluster_offset(clusters[i]);
            self.img[at..at + chunk.len()].copy_from_slice(chunk);
        }
    }

    fn slot(&mut self, dir: Dir) -> usize {
        let n = self.used.entry(dir).or_insert(0);
        let idx = *n;
        *n += 1;
        match dir {
            Dir::Root if self.bits != 32 => self.root_offset() + idx * 32,
            _ => {
                let per = self.cluster_bytes() / 32;
                let cs = self.dir_clusters[&dir].clone();
                self.cluster_offset(cs[idx / per]) + (idx % per) * 32
            }
        }
    }

    fn entry(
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
            let chk = fixture::short_checksum(short);
            for i in (1..=parts).rev() {
                let at = self.slot(dir);
                let mut chars = [0xffffu16; 13];
                for (k, ch) in chars.iter_mut().enumerate() {
                    let idx = (i - 1) * 13 + k;
                    *ch = match idx.cmp(&units.len()) {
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
                for (k, &ch) in chars.iter().enumerate() {
                    let off = match k {
                        0..=4 => 1 + 2 * k,
                        5..=10 => 14 + 2 * (k - 5),
                        _ => 28 + 2 * (k - 11),
                    };
                    e[off..off + 2].copy_from_slice(&ch.to_le_bytes());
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
        put16(e, 22, fixture::DOS_TIME);
        put16(e, 24, fixture::DOS_DATE);
        put16(e, 26, first as u16);
        put32(e, 28, size);
        slots.push(at);
        slots
    }

    fn place_file(
        &mut self,
        dir: Dir,
        long: Option<&str>,
        short: &[u8; 11],
        data: &[u8],
        clusters: &[u32],
    ) {
        self.chain(clusters);
        self.write(clusters, data);
        let first = clusters.first().copied().unwrap_or(0);
        self.entry(dir, long, short, 0x20, first, data.len() as u32);
    }

    fn place_dir(
        &mut self,
        parent: Dir,
        long: Option<&str>,
        short: &[u8; 11],
        cluster: u32,
    ) -> Dir {
        self.chain(&[cluster]);
        self.entry(parent, long, short, 0x10, cluster, 0);
        let me = Dir::Cluster(cluster);
        self.dir_clusters.insert(me, vec![cluster]);
        let parent_first = match parent {
            Dir::Root => 0,
            Dir::Cluster(c) => c,
        };
        self.entry(me, None, b".          ", 0x10, cluster, 0);
        self.entry(me, None, b"..         ", 0x10, parent_first, 0);
        me
    }

    fn update_fsinfo(&mut self) {
        if self.bits != 32 {
            return;
        }
        let fat_off = self.fat_offset(0);
        let mut free = 0u32;
        let mut next = 0xffff_ffffu32;
        for c in 2..self.clusters + 2 {
            let v = le32(&self.img, fat_off + c as usize * 4).unwrap() & FAT32_MASK;
            if v == 0 {
                free += 1;
                if next == 0xffff_ffff {
                    next = c;
                }
            }
        }
        put32(&mut self.img, self.sector + 488, free);
        put32(&mut self.img, self.sector + 492, next);
    }
}

#[test]
fn fat32_grow_and_noop_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let mut f = FatBuilder::new(32, 65_600, 600); // capacity = 600*128 - 2 = 76,798 clusters
    let data = pattern(3000, 91);
    f.place_file(
        Dir::Root,
        Some("keep me.bin"),
        b"KEEPME~1BIN",
        &data,
        &[6, 7, 8, 9, 10, 11],
    );
    f.update_fsinfo();
    let old_len = f.img.len() as u64;
    let grow_clusters = 70_000u64;
    let new_len = f.heap() as u64 + grow_clusters * f.cluster_bytes() as u64;
    let extra = (new_len - old_len) as usize;
    let path = write_disk_image(tmp.path(), "fat32_grow.img", MIB, &f.img, extra + MIB);
    let offset = MIB as u64;
    let before_hashes = read_all_live_hashes(&path, offset, old_len);
    let whole_before = sha256(&fs::read(&path).unwrap());

    // No-op writes 0 bytes.
    let noop = apply_fat(&path, offset, old_len, old_len).expect("fat32 noop");
    assert_eq!(noop.direction, "noop");
    assert_eq!(sha256(&fs::read(&path).unwrap()), whole_before);

    // Grow plan writes 0 bytes.
    let plan = plan_fat(&path, offset, old_len, new_len).expect("fat32 grow plan");
    assert_eq!(plan.direction, "grow");
    assert_eq!(plan.relocated_units, 0);
    assert_eq!(plan.max_bytes, Some((f.heap() as u64) + 76_798 * 512));
    assert_eq!(sha256(&fs::read(&path).unwrap()), whole_before);

    apply_fat(&path, offset, old_len, new_len).expect("fat32 grow apply");
    let after_hashes = read_all_live_hashes(&path, offset, new_len);
    assert_eq!(after_hashes, before_hashes);
    let slice = &fs::read(&path).unwrap()[MIB..MIB + new_len as usize];
    assert_eq!(le32(slice, TOTAL_SECTORS_32).unwrap() as u64, new_len / 512);
    assert_eq!(&slice[..90], &slice[6 * 512..6 * 512 + 90]);
    verify_fsck("/sbin/fsck.vfat", &path, offset, new_len, "fat32 grow");
}

#[test]
fn fat16_tail_occupied_shrink_grow_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    // 10,000 clusters with 60 FAT sectors (capacity = 60*256 - 2 = 15,358 clusters)
    let mut f = FatBuilder::new(16, 10_000, 60);
    let head_data = pattern(1100, 1);
    let tail_data = pattern(2100, 2);
    let straddle_data = pattern(1800, 3);
    let nested_data = pattern(900, 4);

    f.place_file(
        Dir::Root,
        Some("head.txt"),
        b"HEAD    TXT",
        &head_data,
        &[2, 3, 4],
    );
    f.place_file(
        Dir::Root,
        Some("rear payload.bin"),
        b"REARPA~1BIN",
        &tail_data,
        &[8200, 8201, 8800, 9100, 9400],
    );
    f.place_file(
        Dir::Root,
        Some("cross boundary.dat"),
        b"CROSSB~1DAT",
        &straddle_data,
        &[10, 7500, 12, 9200],
    );
    let sub1 = f.place_dir(Dir::Root, Some("Tail Sub"), b"TAILSU~1   ", 8500);
    let sub2 = f.place_dir(sub1, Some("Inner"), b"INNER      ", 8900);
    f.place_file(
        sub2,
        Some("deep.txt"),
        b"DEEP    TXT",
        &nested_data,
        &[9500, 9501],
    );

    let old_len = f.img.len() as u64;
    let offset = MIB as u64;
    let path = write_disk_image(tmp.path(), "fat16.img", MIB, &f.img, 4 * MIB);
    let before_hashes = read_all_live_hashes(&path, offset, old_len);
    let whole_before = sha256(&fs::read(&path).unwrap());

    let shrink_len = f.heap() as u64 + 5000 * 512;
    let plan = plan_fat(&path, offset, old_len, shrink_len).expect("fat16 shrink plan");
    assert_eq!(plan.filesystem, "fat16");
    assert_eq!(plan.direction, "shrink");
    assert_eq!(plan.relocated_units, 11);
    assert_eq!(sha256(&fs::read(&path).unwrap()), whole_before);

    apply_fat(&path, offset, old_len, shrink_len).expect("fat16 shrink apply");
    assert_eq!(
        read_all_live_hashes(&path, offset, shrink_len),
        before_hashes
    );
    verify_fsck("/sbin/fsck.vfat", &path, offset, shrink_len, "fat16 shrink");

    // Grow back up to 12,000 clusters (still within 15,358 FAT capacity).
    let grow_len = f.heap() as u64 + 12_000 * 512;
    let gplan = plan_fat(&path, offset, shrink_len, grow_len).expect("fat16 grow plan");
    assert_eq!(gplan.direction, "grow");
    apply_fat(&path, offset, shrink_len, grow_len).expect("fat16 grow apply");
    assert_eq!(read_all_live_hashes(&path, offset, grow_len), before_hashes);
    verify_fsck("/sbin/fsck.vfat", &path, offset, grow_len, "fat16 grow");
}

#[test]
fn fat16_grow_across_65536_sectors_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    // 64,000 clusters * 512 B + headers (4 + 2*256 + 32 = 548) = 64,548 sectors (< 65,536 -> TotalSectors16)
    // Grow to 65,500 clusters => 66,048 sectors (>= 65,536 -> TotalSectors16=0, TotalSectors32=66048)
    let mut f = FatBuilder::new(16, 64_000, 256);
    let data = pattern(1500, 61);
    f.place_file(
        Dir::Root,
        Some("boundary.bin"),
        b"BOUNDA~1BIN",
        &data,
        &[2, 3, 4],
    );
    let old_len = f.img.len() as u64;
    let new_len = f.heap() as u64 + 65_500 * 512;
    let extra = (new_len - old_len) as usize;
    let path = write_disk_image(tmp.path(), "fat16_65k.img", 0, &f.img, extra);
    let before_hashes = read_all_live_hashes(&path, 0, old_len);
    apply_fat(&path, 0, old_len, new_len).expect("fat16 grow across 65536");
    let full = fs::read(&path).unwrap();
    assert_eq!(le16(&full, TOTAL_SECTORS_16).unwrap(), 0);
    assert_eq!(le32(&full, TOTAL_SECTORS_32).unwrap() as u64, new_len / 512);
    assert_eq!(read_all_live_hashes(&path, 0, new_len), before_hashes);
    verify_fsck("/sbin/fsck.vfat", &path, 0, new_len, "fat16 grow 65k");
}

#[test]
fn exfat_tail_occupied_shrink_converts_no_fat_chain_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let mut x = ExFatBuilder::new(256, 8, 2, 3, 4);
    let head_data = pattern(5000, 10);
    let tail_nfc_data = pattern(4 * 4096, 20);
    let straddle_data = pattern(3 * 4096 + 123, 30);
    let nested_data = pattern(2 * 4096 + 7, 40);

    // Put head files on alternating clusters so head free space is FRAGMENTED!
    // (free clusters in head will be 6, 8, 10, 12, ... — no contiguous 4-cluster run!)
    let mut head_idx = 5u32;
    x.place_file(
        4,
        "head_a.bin",
        &head_data,
        &[head_idx, head_idx + 2],
        false,
    );
    head_idx += 4;
    // Block every even/odd slot in the early head so the 4-cluster NoFatChain file must split!
    for i in 0..8u32 {
        let c = head_idx + i * 2;
        x.place_file(
            4,
            &format!("pin_{i}.dat"),
            &pattern(512, i as u8 + 50),
            &[c],
            true,
        );
    }
    // Note: free holes in 2..96 exist at 7, 10, 12, 14, 16... — wait: cluster 6 is free only
    // once; let's check clusters 7, 8 are consecutive? No: head_a used [5, 7], pins use 9,11,13,15,17,19,21,23!
    // So free slots are 6, 8, 10, 12, 14, 16, 18, 20, 22... strictly non-contiguous!
    let _ = &x.img;

    // Wait: shrink target will be 28 clusters (heap + 28 * 4096), leaving head free slots
    // [6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 25, 26, 27, 28, 29] -> 6, 8, 10, 12 are taken FIRST
    // by ascending tail clusters! So tail_nfc MUST get non-contiguous clusters!
    // Tail NoFatChain file in rear 75-95% (clusters 200..=203)
    let tail_nfc_off = x.place_file(
        4,
        "tail_contiguous.bin",
        &tail_nfc_data,
        &[200, 201, 202, 203],
        true, // NoFatChain!
    );
    // Straddling FAT-chained file (head cluster 24 + tail clusters 210, 211)
    x.place_file(
        4,
        "straddle_frag.dat",
        &straddle_data,
        &[24, 210, 211, 25],
        false,
    );
    // Tail nested subdirectory (NoFatChain, cluster 220) with a child file (clusters 225, 226)
    x.place_dir(4, "TailDir", 220, true);
    x.place_file(220, "nested.txt", &nested_data, &[225, 226, 227], true);

    let old_len = x.img.len() as u64;
    let offset = MIB as u64;
    let path = write_disk_image(tmp.path(), "exfat.img", MIB, &x.img, MIB);
    let before_hashes = read_all_live_hashes(&path, offset, old_len);
    let whole_before = sha256(&fs::read(&path).unwrap());

    let new_clusters = 30u64;
    let new_len = x.heap as u64 + new_clusters * x.cluster as u64;
    let plan = plan_exfat(&path, offset, old_len, new_len).expect("exfat shrink plan");
    assert_eq!(plan.filesystem, "exfat");
    assert_eq!(plan.direction, "shrink");
    assert_eq!(plan.relocated_units, 10); // 4 + 2 + 1 + 3
    assert_eq!(sha256(&fs::read(&path).unwrap()), whole_before);

    apply_exfat(&path, offset, old_len, new_len).expect("exfat shrink apply");
    assert_eq!(read_all_live_hashes(&path, offset, new_len), before_hashes);

    // Verify tail_contiguous.bin was converted from NoFatChain to FAT-chained with valid SetChecksum!
    let slice = &fs::read(&path).unwrap()[MIB..MIB + new_len as usize];
    let set_len = 4 * 32; // 0x85 + 0xC0 + 2x 0xC1 ("tail_contiguous.bin" = 19 chars)
    let raw_set = &slice[tail_nfc_off..tail_nfc_off + set_len];
    assert_eq!(
        raw_set[32 + EX_FLAGS] & EX_NO_FAT_CHAIN,
        0,
        "NoFatChain must be cleared"
    );
    assert_eq!(
        le16(raw_set, EX_SET_CHECKSUM).unwrap(),
        crate::fs_fat::exfat::set_checksum(raw_set),
        "SetChecksum must be valid after NoFatChain conversion"
    );
    // Main and backup boot region checksums valid & equal.
    assert_eq!(&slice[..12 * 512], &slice[12 * 512..24 * 512]);
    assert_eq!(
        le32(slice, 11 * 512).unwrap(),
        fixture::boot_checksum(&slice[..12 * 512], 512)
    );
    assert_eq!(
        le32(slice, 23 * 512).unwrap(),
        fixture::boot_checksum(&slice[12 * 512..24 * 512], 512)
    );
    // Real fsck.exfat -n verification!
    verify_fsck("/sbin/fsck.exfat", &path, offset, new_len, "exfat shrink");
}

#[test]
fn exfat_tail_bitmap_and_upcase_shrink_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    // Place Allocation Bitmap at cluster 120 and Up-case Table at cluster 121 (in tail!).
    let mut x = ExFatBuilder::new(128, 8, 120, 121, 4);
    let data = pattern(3 * 4096, 77);
    x.place_file(4, "tail_file.bin", &data, &[115, 116, 117], true);

    let old_len = x.img.len() as u64;
    let path = write_disk_image(tmp.path(), "exfat_sys.img", 0, &x.img, 0);
    let before_hashes = read_all_live_hashes(&path, 0, old_len);
    let new_len = x.heap as u64 + 32 * x.cluster as u64;
    let plan = plan_exfat(&path, 0, old_len, new_len).expect("plan sys shrink");
    assert_eq!(plan.relocated_units, 5); // 3 file + bitmap + upcase
    assert!(
        plan.affected_files
            .iter()
            .any(|p| p == "[Allocation Bitmap]")
    );
    assert!(plan.affected_files.iter().any(|p| p == "[Up-case Table]"));

    apply_exfat(&path, 0, old_len, new_len).expect("apply sys shrink");
    assert_eq!(read_all_live_hashes(&path, 0, new_len), before_hashes);
    verify_fsck("/sbin/fsck.exfat", &path, 0, new_len, "exfat sys shrink");
}

#[test]
fn exfat_grow_past_bitmap_cluster_boundary_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    // 32,768 clusters * 4 KiB => Allocation Bitmap is 4,096 bytes = EXACTLY 1 cluster!
    // FAT length 320 sectors => 40,960 entries => room to grow to 36,000 clusters (bm = 4,500 bytes = 2 clusters).
    let mut x = ExFatBuilder::new(32_768, 320, 2, 3, 4);
    let data = pattern(5000, 99);
    x.place_file(4, "before_grow.bin", &data, &[5, 6], false);
    let old_len = x.img.len() as u64;
    let new_clusters = 36_000u64;
    let new_len = x.heap as u64 + new_clusters * x.cluster as u64;
    let extra = (new_len - old_len) as usize;
    let path = write_disk_image(tmp.path(), "exfat_grow.img", 0, &x.img, extra);
    let before_hashes = read_all_live_hashes(&path, 0, old_len);
    let whole_before = sha256(&fs::read(&path).unwrap());

    let plan = plan_exfat(&path, 0, old_len, new_len).expect("exfat grow plan");
    assert_eq!(plan.direction, "grow");
    assert_eq!(sha256(&fs::read(&path).unwrap()), whole_before);

    apply_exfat(&path, 0, old_len, new_len).expect("exfat grow apply");
    assert_eq!(read_all_live_hashes(&path, 0, new_len), before_hashes);

    let full = fs::read(&path).unwrap();
    // Root directory entry 0 is Allocation Bitmap (0x81); verify DataLength == 4500 and 2-cluster FAT chain.
    let bm_entry_off = x.cluster_offset(4);
    assert_eq!(full[bm_entry_off], EX_BITMAP);
    assert_eq!(le64(&full, bm_entry_off + EX_DATA_LENGTH).unwrap(), 4500);
    let bm_next = le32(&full, x.fat_offset + 2 * 4).unwrap();
    assert!(
        (2..36_002).contains(&bm_next),
        "bitmap must chain to a second cluster"
    );
    assert_eq!(
        le32(&full, x.fat_offset + bm_next as usize * 4).unwrap(),
        0xffff_ffff
    );
    assert_eq!(&full[..12 * 512], &full[12 * 512..24 * 512]);
    verify_fsck("/sbin/fsck.exfat", &path, 0, new_len, "exfat grow bitmap");
}

#[test]
fn honest_refusals_write_zero_bytes() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. FAT32 DIRTY_FILESYSTEM + FAT_TYPE_BOUNDARY + FAT_TABLE_LIMIT + INSUFFICIENT_SPACE
    {
        let mut f = FatBuilder::new(32, 65_600, 513); // capacity = 513*128 - 2 = 65,662 clusters
        f.place_file(
            Dir::Root,
            None,
            b"FILL    BIN",
            &pattern(60 * 512, 1),
            &(6..66).collect::<Vec<_>>(),
        );
        f.set_fat(0, 1, 0x07ff_ffff); // clear clean bit 0x0800_0000
        let old_len = f.img.len() as u64;
        let path = write_disk_image(tmp.path(), "fat32_dirty.img", 0, &f.img, MIB);
        let before = sha256(&fs::read(&path).unwrap());
        let err = apply_fat(&path, 0, old_len, old_len - 10 * 512)
            .unwrap_err()
            .to_string();
        assert!(err.contains("DIRTY_FILESYSTEM"), "{err}");
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        // Clean it, then verify FAT32 -> FAT16 boundary refusal.
        f.set_fat(0, 1, 0x0fff_ffff);
        f.set_fat(1, 1, 0x0fff_ffff);
        let path = write_disk_image(tmp.path(), "fat32_refuse.img", 0, &f.img, 4 * MIB);
        let before = sha256(&fs::read(&path).unwrap());
        let too_small = f.heap() as u64 + 65_524 * 512;
        let err = apply_fat(&path, 0, old_len, too_small)
            .unwrap_err()
            .to_string();
        assert!(err.contains("FAT_TYPE_BOUNDARY"), "{err}");
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        // Grow past FAT table capacity (65,662).
        let too_big = f.heap() as u64 + 66_000 * 512;
        let err = apply_fat(&path, 0, old_len, too_big)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("FAT_TABLE_LIMIT") && err.contains("max_bytes="),
            "{err}"
        );
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        // Backing file too short for grow.
        let short_path = write_disk_image(tmp.path(), "fat32_short.img", 0, &f.img, 0);
        let short_before = sha256(&fs::read(&short_path).unwrap());
        let grow_ok = f.heap() as u64 + 65_650 * 512;
        assert!(apply_fat(&short_path, 0, old_len, grow_ok).is_err());
        assert_eq!(sha256(&fs::read(&short_path).unwrap()), short_before);
    }

    // 2. FAT16 DIRTY_FILESYSTEM + FAT_TYPE_BOUNDARY + INSUFFICIENT_SPACE + FAT_TABLE_LIMIT
    {
        let mut f = FatBuilder::new(16, 4200, 17); // capacity = 17*256 - 2 = 4,350 clusters
        f.place_file(
            Dir::Root,
            None,
            b"BIG     BIN",
            &pattern(4150 * 512, 2),
            &(2..4152).collect::<Vec<_>>(),
        );
        let old_len = f.img.len() as u64;
        let path = write_disk_image(tmp.path(), "fat16_refuse.img", 0, &f.img, MIB);
        let before = sha256(&fs::read(&path).unwrap());

        let err = apply_fat(&path, 0, old_len, f.heap() as u64 + 4100 * 512)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("INSUFFICIENT_SPACE") && err.contains("min_bytes="),
            "{err}"
        );
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        let err = apply_fat(&path, 0, old_len, f.heap() as u64 + 4084 * 512)
            .unwrap_err()
            .to_string();
        assert!(err.contains("FAT_TYPE_BOUNDARY"), "{err}");
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        let err = apply_fat(&path, 0, old_len, f.heap() as u64 + 4500 * 512)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("FAT_TABLE_LIMIT") && err.contains("max_bytes="),
            "{err}"
        );
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        f.set_fat(0, 1, 0x7fff);
        let dirty_path = write_disk_image(tmp.path(), "fat16_dirty.img", 0, &f.img, 0);
        let dirty_before = sha256(&fs::read(&dirty_path).unwrap());
        let err = apply_fat(&dirty_path, 0, old_len, f.heap() as u64 + 4180 * 512)
            .unwrap_err()
            .to_string();
        assert!(err.contains("DIRTY_FILESYSTEM"), "{err}");
        assert_eq!(sha256(&fs::read(&dirty_path).unwrap()), dirty_before);
    }

    // 3. exFAT DIRTY_FILESYSTEM + INSUFFICIENT_SPACE + FAT_TABLE_LIMIT
    {
        let mut x = ExFatBuilder::new(64, 1, 2, 3, 4); // FAT holds 128 entries => 126 clusters max
        x.place_file(
            4,
            "fill.bin",
            &pattern(50 * 4096, 3),
            &(5..55).collect::<Vec<_>>(),
            true,
        );
        let old_len = x.img.len() as u64;
        let path = write_disk_image(tmp.path(), "exfat_refuse.img", 0, &x.img, 4 * MIB);
        let before = sha256(&fs::read(&path).unwrap());

        let err = apply_exfat(&path, 0, old_len, x.heap as u64 + 20 * 4096)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("INSUFFICIENT_SPACE") && err.contains("min_bytes="),
            "{err}"
        );
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        let err = apply_exfat(&path, 0, old_len, x.heap as u64 + 200 * 4096)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("FAT_TABLE_LIMIT") && err.contains("max_bytes="),
            "{err}"
        );
        assert_eq!(sha256(&fs::read(&path).unwrap()), before);

        // Set VolumeDirty (bit 1) in main boot region (excluded from checksum!).
        put16(&mut x.img, EXFAT_VOLUME_FLAGS, 0x0002);
        let dirty_path = write_disk_image(tmp.path(), "exfat_dirty.img", 0, &x.img, 0);
        let dirty_before = sha256(&fs::read(&dirty_path).unwrap());
        let err = apply_exfat(&dirty_path, 0, old_len, x.heap as u64 + 60 * 4096)
            .unwrap_err()
            .to_string();
        assert!(err.contains("DIRTY_FILESYSTEM"), "{err}");
        assert_eq!(sha256(&fs::read(&dirty_path).unwrap()), dirty_before);
    }
}

#[test]
fn fat32_tail_root_directory_and_bad_clusters_shrink_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let mut f = FatBuilder::new(32, 66_000, 520);
    // Replace root cluster with a tail cluster (65,800) to test BPB ROOT_CLUSTER update!
    let old_root = vec![2, 3, 4, 5];
    let old_root_bytes: Vec<u8> = old_root
        .iter()
        .flat_map(|&c| {
            let off = f.cluster_offset(c);
            f.img[off..off + 512].to_vec()
        })
        .collect();
    for &c in &old_root {
        f.set_fat(0, c, 0);
        f.set_fat(1, c, 0);
    }
    let tail_root = vec![65_800u32];
    f.chain(&tail_root);
    let root_off = f.cluster_offset(65_800);
    f.img[root_off..root_off + 512].copy_from_slice(&old_root_bytes[..512]);
    put32(&mut f.img, ROOT_CLUSTER, 65_800);
    let boot = f.img[..512].to_vec();
    f.img[6 * 512..7 * 512].copy_from_slice(&boot);
    f.dir_clusters.insert(Dir::Root, tail_root);
    f.used.insert(Dir::Root, 1); // volume label already at slot 0

    // Place a bad cluster in head (cluster 2) and one in tail (cluster 65,900).
    f.set_fat(0, 2, FAT32_BAD);
    f.set_fat(1, 2, FAT32_BAD);
    f.set_fat(0, 65_900, FAT32_BAD);
    f.set_fat(1, 65_900, FAT32_BAD);

    let sub = f.place_dir(Dir::Root, Some("UnderTailRoot"), b"UNDERT~1   ", 65_850);
    let data = pattern(1200, 88);
    f.place_file(
        sub,
        Some("inside.bin"),
        b"INSIDE~1BIN",
        &data,
        &[65_860, 65_861, 65_862],
    );
    f.update_fsinfo();

    let old_len = f.img.len() as u64;
    let new_len = f.heap() as u64 + 65_530 * 512;
    let path = write_disk_image(tmp.path(), "fat32_root_tail.img", 0, &f.img, 0);
    let before_hashes = read_all_live_hashes(&path, 0, old_len);
    let plan = plan_fat(&path, 0, old_len, new_len).expect("plan tail root");
    assert_eq!(plan.relocated_units, 5); // root + sub + 3 file clusters
    assert!(plan.affected_files.iter().any(|p| p == "/"));
    assert!(plan.warnings.iter().any(|w| w.contains("bad cluster")));

    apply_fat(&path, 0, old_len, new_len).expect("apply tail root");
    let full = fs::read(&path).unwrap();
    // Cluster 2 was bad, so relocated root must skip cluster 2 and land at cluster 3!
    assert_eq!(le32(&full, ROOT_CLUSTER).unwrap(), 3);
    assert_eq!(le32(&full, 6 * 512 + ROOT_CLUSTER).unwrap(), 3);
    assert_eq!(read_all_live_hashes(&path, 0, new_len), before_hashes);
    verify_fsck(
        "/sbin/fsck.vfat",
        &path,
        0,
        new_len,
        "fat32 tail root + bad",
    );
}

#[test]
fn exfat_noop_and_straddling_dir_entry_set_shrink_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    // Build exFAT with a 2-cluster root directory where the second cluster is in the tail
    // and an entry set (0x85 + 0xC0 + 2x 0xC1) straddles the boundary between cluster 4 and 120!
    let mut x = ExFatBuilder::new(128, 8, 2, 3, 4);
    x.set_fat(4, 120);
    x.set_fat(120, 0xffff_ffff);
    x.mark(120, true);
    // Advance root slot index to 126 (slot 126 = byte 4032, leaving only 2 slots = 64 bytes
    // before the 4096-byte boundary, so a 4-entry set straddles cluster 4 -> cluster 120!).
    let mut filler = [0u8; 32];
    filler[0] = 0x05; // unused deleted entry marker (keeps directory scan going past slot 125)
    for _ in 3..126 {
        x.put_entry(4, &filler);
    }
    let long_name = "straddling_entry_name.bin"; // 25 chars -> 2x 0xC1 => 4 entries (128 bytes)
    let data = pattern(3 * 4096 + 9, 42);
    for &c in &[122u32, 123, 124, 125] {
        x.mark(c, true);
    }
    let units: Vec<u16> = long_name.encode_utf16().collect();
    let mut set = vec![0u8; 4 * 32];
    set[0] = 0x85;
    set[1] = 3;
    put16(&mut set, 4, 0x20);
    let stamp: u32 = ((2024 - 1980) << 25) | (5 << 21) | (6 << 16) | (12 << 11) | (34 << 5) | 28;
    put32(&mut set, 8, stamp);
    put32(&mut set, 12, stamp);
    put32(&mut set, 16, stamp);
    set[23] = 0x80 | 36;
    set[32] = 0xc0;
    set[33] = 0x03; // AllocationPossible | NoFatChain
    set[35] = units.len() as u8;
    let mut h = 0u16;
    for &u in &units {
        let up = if (0x61..=0x7a).contains(&u) {
            u - 0x20
        } else {
            u
        };
        h = h.rotate_right(1).wrapping_add(up & 0xff);
        h = h.rotate_right(1).wrapping_add(up >> 8);
    }
    put16(&mut set, 36, h);
    put64(&mut set, 40, data.len() as u64);
    put32(&mut set, 52, 122);
    put64(&mut set, 56, data.len() as u64);
    for k in 0..2 {
        let at = 64 + k * 32;
        set[at] = 0xc1;
        for c in 0..15 {
            if let Some(&u) = units.get(k * 15 + c) {
                put16(&mut set, at + 2 + 2 * c, u);
            }
        }
    }
    let chk = crate::fs_fat::exfat::set_checksum(&set);
    put16(&mut set, 2, chk);
    let c4_end = x.cluster_offset(4) + 126 * 32;
    x.img[c4_end..c4_end + 64].copy_from_slice(&set[..64]);
    let c120 = x.cluster_offset(120);
    x.img[c120..c120 + 64].copy_from_slice(&set[64..128]);
    for (i, chunk) in data.chunks(x.cluster).enumerate() {
        let off = x.cluster_offset(122 + i as u32);
        x.img[off..off + chunk.len()].copy_from_slice(chunk);
    }

    let old_len = x.img.len() as u64;
    let path = write_disk_image(tmp.path(), "exfat_straddle_dir.img", 0, &x.img, 0);
    let whole_before = sha256(&fs::read(&path).unwrap());
    let noop = apply_exfat(&path, 0, old_len, old_len).expect("exfat noop");
    assert_eq!(noop.direction, "noop");
    assert_eq!(sha256(&fs::read(&path).unwrap()), whole_before);

    let before_hashes = read_all_live_hashes(&path, 0, old_len);
    let new_len = x.heap as u64 + 32 * x.cluster as u64;
    let plan = plan_exfat(&path, 0, old_len, new_len).expect("plan straddle dir");
    assert_eq!(plan.relocated_units, 5); // cluster 120 (root part 2) + 122..=125
    apply_exfat(&path, 0, old_len, new_len).expect("apply straddle dir");
    assert_eq!(read_all_live_hashes(&path, 0, new_len), before_hashes);
    verify_fsck("/sbin/fsck.exfat", &path, 0, new_len, "exfat straddle dir");
}
